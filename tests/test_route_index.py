from __future__ import annotations

import random

import pytest

from starlette.convertors import StringConvertor
from starlette.responses import PlainTextResponse
from starlette.routing import Host, Mount, Route, RouteIndex, RoutePattern, WebSocketRoute

endpoint = PlainTextResponse("ok")


def test_route_index_refreshes_candidates_and_patterns() -> None:
    candidates = ["first", "second", "fallback"]
    patterns = {
        "first": RoutePattern("/first", {}),
        "second": RoutePattern("/second/{value}", {}),
    }
    indexed: list[str] = []

    def get_pattern(candidate: str) -> RoutePattern | None:
        indexed.append(candidate)
        return patterns.get(candidate)

    index = RouteIndex(candidates, get_pattern)
    assert indexed == ["first", "second", "fallback"]
    candidates.reverse()

    assert index.candidates("/first") == ["fallback", "first"]
    assert indexed == ["first", "second", "fallback", "fallback", "second", "first"]
    assert index.candidates("/missing") == ["fallback"]


def test_route_index_returns_a_new_candidate_list() -> None:
    index = RouteIndex(["first"], lambda candidate: None)

    candidates = index.candidates("/first")
    candidates.clear()

    assert index.candidates("/first") == ["first"]


def test_route_pattern_from_builtin_routes() -> None:
    route = Route("/{value}", endpoint)
    websocket_route = WebSocketRoute("/ws/{value}", endpoint)
    mount = Mount("/mounted", app=PlainTextResponse("mounted"))

    assert RoutePattern.from_route(route) == RoutePattern(route.path, route.param_convertors)
    assert RoutePattern.from_route(websocket_route) == RoutePattern(
        websocket_route.path, websocket_route.param_convertors
    )
    assert RoutePattern.from_route(mount) == RoutePattern(mount.path + "/{path:path}", mount.param_convertors)
    assert RoutePattern.from_route(Host("example.org", app=PlainTextResponse("hosted"))) is None


def candidate_paths(paths: list[str], path: str) -> list[str]:
    index = RouteIndex([Route(route_path, endpoint) for route_path in paths], RoutePattern.from_route)
    return [route.path for route in index.candidates(path)]


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/users", ["/users"]),
        ("/users/", ["/users/"]),
        ("/users/me", ["/users/{id:int}", "/users/me", "/users/{name}"]),
        ("/users/1/posts", ["/users/{id}/posts"]),
        ("/users/1/missing", []),
        ("/missing", []),
    ],
)
def test_route_index_narrows_in_registration_order(path: str, expected: list[str]) -> None:
    paths = ["/users", "/users/{id:int}", "/users/", "/users/me", "/users/{name}", "/users/{id}/posts"]
    assert candidate_paths(paths, path) == expected


@pytest.mark.parametrize("segment", ["{rest:path}", "v{version:int}", "{name}:disable", "{first}-{last}"])
def test_route_index_keeps_unindexable_segments_under_their_prefix(segment: str) -> None:
    route_path = f"/files/{segment}"
    assert candidate_paths([route_path], "/files/a/b") == [route_path]
    assert candidate_paths([route_path], "/other") == []


def test_route_index_does_not_trust_convertor_subclasses() -> None:
    class MultiSegmentConvertor(StringConvertor):
        regex = ".*"

    index = RouteIndex(["route"], lambda candidate: RoutePattern("/files/{name}", {"name": MultiSegmentConvertor()}))
    assert index.candidates("/files/a/b") == ["route"]


def test_route_index_returns_replaced_route_that_compares_equal() -> None:
    routes = [Route("/", endpoint)]
    index = RouteIndex(routes, RoutePattern.from_route)
    replacement = Route("/", endpoint)
    assert replacement == routes[0]
    routes[0] = replacement

    assert index.candidates("/")[0] is replacement


@pytest.mark.parametrize("seed", range(25))
def test_route_index_never_drops_a_matching_route(seed: int) -> None:
    rng = random.Random(seed)
    static = ["", "api", "users", "me", "v1"]
    dynamic = ["{p%d}", "{p%d:int}", "{p%d:float}", "{p%d:uuid}", "{p%d:path}", "{p%d}:me", "v{p%d:int}"]
    values = static + ["42", "2.5", "me:me", "EC38DF32-CEDA-4CFA-9B4A-1AEB94AD551A", "ec38df32ceda4cfa9b4a1aeb94ad551a"]
    routes: list[Route] = []
    for _ in range(150):
        depth = rng.randint(1, 5)
        segments = [rng.choice(static) if rng.random() < 0.6 else rng.choice(dynamic) % i for i in range(depth)]
        routes.append(Route("/" + "/".join(segments), endpoint))
    index = RouteIndex(routes, RoutePattern.from_route)

    for _ in range(1000):
        path = "/" + "/".join(rng.choice(values) for _ in range(rng.randint(1, 6)))
        matching = [route for route in routes if route.path_regex.match(path)]
        assert [route for route in index.candidates(path) if route.path_regex.match(path)] == matching
