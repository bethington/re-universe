"""Apache AGE graph query routes."""

from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.database import get_pool

router = APIRouter(tags=["graph"])
logger = logging.getLogger(__name__)

AGE_UNAVAILABLE_MSG = (
    "Apache AGE extension is not installed on this database server. "
    "Install AGE and run migration 002_age_graph.sql to enable graph queries."
)


# ---------------------------------------------------------------------------
# Request / Response models
# ---------------------------------------------------------------------------

class CypherRequest(BaseModel):
    cypher: str
    params: dict[str, Any] = Field(default_factory=dict)


class GraphNode(BaseModel):
    id: Any
    label: str
    properties: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    id: Any
    label: str
    start_id: Any
    end_id: Any
    properties: dict[str, Any] = Field(default_factory=dict)


class NeighborsResponse(BaseModel):
    node: GraphNode | None = None
    neighbors: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)


class PathNode(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]


class PathsResponse(BaseModel):
    paths: list[PathNode] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

async def _check_age_available() -> bool:
    """Check if the AGE extension is loaded."""
    pool = get_pool()
    row = await pool.fetchval(
        "SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname = 'age')"
    )
    return bool(row)


async def _age_query(cypher: str, graph: str = "re_knowledge") -> list[dict]:
    """Execute a Cypher query via AGE and return parsed results."""
    pool = get_pool()
    # AGE requires search_path to include ag_catalog
    sql = f"""
        SELECT * FROM cypher('{graph}', $cypher$
            {cypher}
        $cypher$) AS (result agtype);
    """
    async with pool.acquire() as conn:
        await conn.execute("SET search_path = ag_catalog, re_kb, public")
        try:
            rows = await conn.fetch(sql)
        except Exception as exc:
            logger.error("Cypher query failed: %s", exc)
            raise HTTPException(400, f"Cypher query error: {exc}")
    return [_parse_agtype(row["result"]) for row in rows]


def _parse_agtype(val: Any) -> Any:
    """Parse an agtype value into a Python dict/list/scalar."""
    if val is None:
        return None
    if isinstance(val, str):
        try:
            return json.loads(val)
        except (json.JSONDecodeError, TypeError):
            return val
    return val


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.post("/query")
async def cypher_query(body: CypherRequest):
    if not await _check_age_available():
        raise HTTPException(503, AGE_UNAVAILABLE_MSG)
    results = await _age_query(body.cypher)
    return {"results": results}


@router.get("/neighbors/{node_type}/{node_id}", response_model=NeighborsResponse)
async def get_neighbors(node_type: str, node_id: int):
    if not await _check_age_available():
        raise HTTPException(503, AGE_UNAVAILABLE_MSG)

    # Find the node and its neighbors via outgoing and incoming edges
    cypher = f"""
        MATCH (n:{node_type} {{id: {node_id}}})-[e]-(m)
        RETURN n, e, m
    """
    results = await _age_query(cypher)

    node = None
    neighbors: list[GraphNode] = []
    edges: list[GraphEdge] = []
    seen_neighbors: set = set()

    for row in results:
        if isinstance(row, dict):
            # Single result column -- parse vertex/edge triples
            pass
        elif isinstance(row, list) and len(row) >= 3:
            n_data, e_data, m_data = row[0], row[1], row[2]
            if node is None and isinstance(n_data, dict):
                node = GraphNode(
                    id=n_data.get("id"),
                    label=n_data.get("label", node_type),
                    properties={k: v for k, v in n_data.items() if k not in ("id", "label")},
                )
            if isinstance(m_data, dict):
                m_id = m_data.get("id")
                if m_id not in seen_neighbors:
                    seen_neighbors.add(m_id)
                    neighbors.append(GraphNode(
                        id=m_id,
                        label=m_data.get("label", ""),
                        properties={k: v for k, v in m_data.items() if k not in ("id", "label")},
                    ))
            if isinstance(e_data, dict):
                edges.append(GraphEdge(
                    id=e_data.get("id"),
                    label=e_data.get("label", ""),
                    start_id=e_data.get("start_id"),
                    end_id=e_data.get("end_id"),
                    properties={k: v for k, v in e_data.items()
                                if k not in ("id", "label", "start_id", "end_id")},
                ))

    return NeighborsResponse(node=node, neighbors=neighbors, edges=edges)


@router.get("/paths", response_model=PathsResponse)
async def find_paths(
    from_type: str = Query(...),
    from_id: int = Query(...),
    to_type: str = Query(...),
    to_id: int = Query(...),
    max_depth: int = Query(3, ge=1, le=10),
):
    if not await _check_age_available():
        raise HTTPException(503, AGE_UNAVAILABLE_MSG)

    cypher = f"""
        MATCH path = (a:{from_type} {{id: {from_id}}})-[*1..{max_depth}]-(b:{to_type} {{id: {to_id}}})
        RETURN path
    """
    results = await _age_query(cypher)

    paths: list[PathNode] = []
    for row in results:
        nodes: list[GraphNode] = []
        path_edges: list[GraphEdge] = []

        if isinstance(row, dict) and "vertices" in row:
            for v in row.get("vertices", []):
                nodes.append(GraphNode(
                    id=v.get("id"),
                    label=v.get("label", ""),
                    properties={k: v2 for k, v2 in v.items() if k not in ("id", "label")},
                ))
            for e in row.get("edges", []):
                path_edges.append(GraphEdge(
                    id=e.get("id"),
                    label=e.get("label", ""),
                    start_id=e.get("start_id"),
                    end_id=e.get("end_id"),
                    properties={k: v2 for k, v2 in e.items()
                                if k not in ("id", "label", "start_id", "end_id")},
                ))
        elif isinstance(row, list):
            for item in row:
                if isinstance(item, dict):
                    if "start_id" in item:
                        path_edges.append(GraphEdge(
                            id=item.get("id"),
                            label=item.get("label", ""),
                            start_id=item.get("start_id"),
                            end_id=item.get("end_id"),
                            properties={k: v2 for k, v2 in item.items()
                                        if k not in ("id", "label", "start_id", "end_id")},
                        ))
                    else:
                        nodes.append(GraphNode(
                            id=item.get("id"),
                            label=item.get("label", ""),
                            properties={k: v2 for k, v2 in item.items() if k not in ("id", "label")},
                        ))

        if nodes or path_edges:
            paths.append(PathNode(nodes=nodes, edges=path_edges))

    return PathsResponse(paths=paths)
