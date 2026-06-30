"""
FraudShield AI: Fraud Network Graph Mapper

Maps fraud campaigns by linking victims, scammer identities, mule accounts,
devices and phone numbers into a persistent graph using Neo4j.

For the demo, falls back to in-memory networkx graph if Neo4j is unavailable.
"""

import json
import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

try:
    import networkx as nx
    HAS_NX = True
except ImportError:
    HAS_NX = False

try:
    from neo4j import GraphDatabase
    HAS_NEO4J = True
except ImportError:
    HAS_NEO4J = False


# ── Data classes ──────────────────────────────────────────────────────────────

@dataclass
class FraudNode:
    node_id: str
    node_type: str          # victim | scammer | mule_account | device | phone_number | ip
    attributes: dict = field(default_factory=dict)
    risk_score: float = 0.0
    first_seen: str = ""
    last_seen: str = ""


@dataclass
class FraudEdge:
    source_id: str
    target_id: str
    relationship: str       # CALLED | TRANSFERRED_TO | LINKED_DEVICE | SAME_CAMPAIGN
    confidence: float = 1.0
    metadata: dict = field(default_factory=dict)


@dataclass
class CampaignCluster:
    cluster_id: str
    node_count: int
    victim_count: int
    scammer_nodes: list[str]
    mule_accounts: list[str]
    total_reported_loss_inr: float
    first_complaint: str
    last_complaint: str
    risk_level: str         # LOW | MEDIUM | HIGH | CRITICAL


# ── In-memory graph (demo fallback) ──────────────────────────────────────────

class InMemoryFraudGraph:
    """Lightweight networkx-based graph for demo and testing."""

    def __init__(self):
        if not HAS_NX:
            raise ImportError("pip install networkx")
        self.G = nx.DiGraph()
        self._seed_demo_data()

    def _node_hash(self, value: str) -> str:
        return hashlib.md5(value.encode()).hexdigest()[:10]

    def _seed_demo_data(self):
        """Seed a realistic synthetic fraud campaign for the demo."""
        # Campaign A: digital arrest scam ring
        nodes = [
            ("phone_+91-11-9876", "phone_number", {"spoofed": True, "reported_count": 47}, 0.92),
            ("phone_+91-22-5544", "phone_number", {"spoofed": True, "reported_count": 23}, 0.88),
            ("scammer_VK_001",    "scammer",       {"alias": "Officer Verma", "language": "Hindi"}, 0.95),
            ("scammer_RK_002",    "scammer",       {"alias": "Officer Rao", "language": "Telugu"}, 0.91),
            ("mule_SBI_4421",     "mule_account",  {"bank": "SBI", "district": "Noida"}, 0.87),
            ("mule_HDFC_7733",    "mule_account",  {"bank": "HDFC", "district": "Gurugram"}, 0.83),
            ("device_IMEI_A1",    "device",        {"model": "Redmi 9", "state": "UP"}, 0.78),
            ("victim_001",        "victim",        {"district": "Lucknow", "loss_inr": 85000}, 0.0),
            ("victim_002",        "victim",        {"district": "Kanpur", "loss_inr": 120000}, 0.0),
            ("victim_003",        "victim",        {"district": "Varanasi", "loss_inr": 45000}, 0.0),
        ]
        for nid, ntype, attrs, risk in nodes:
            self.G.add_node(nid, node_type=ntype, risk_score=risk,
                            first_seen="2024-09-01", **attrs)

        edges = [
            ("scammer_VK_001", "phone_+91-11-9876", "USES_NUMBER"),
            ("scammer_RK_002", "phone_+91-22-5544", "USES_NUMBER"),
            ("phone_+91-11-9876", "victim_001", "CALLED"),
            ("phone_+91-11-9876", "victim_002", "CALLED"),
            ("phone_+91-22-5544", "victim_003", "CALLED"),
            ("victim_001", "mule_SBI_4421", "TRANSFERRED_TO"),
            ("victim_002", "mule_SBI_4421", "TRANSFERRED_TO"),
            ("victim_003", "mule_HDFC_7733", "TRANSFERRED_TO"),
            ("scammer_VK_001", "device_IMEI_A1", "USES_DEVICE"),
            ("scammer_RK_002", "device_IMEI_A1", "USES_DEVICE"),
            ("scammer_VK_001", "scammer_RK_002", "SAME_CAMPAIGN"),
        ]
        for src, tgt, rel in edges:
            self.G.add_edge(src, tgt, relationship=rel, confidence=0.9)

    def add_case(self, phone_number: str, victim_id: str,
                 transferred_to_account: Optional[str] = None,
                 loss_inr: float = 0.0) -> dict:
        """Add a new fraud case and return graph context."""
        phone_hash = self._node_hash(phone_number)
        pid = f"phone_{phone_number}"
        vid = f"victim_{victim_id[:8]}"

        if pid not in self.G:
            self.G.add_node(pid, node_type="phone_number", risk_score=0.5,
                            first_seen=datetime.now().isoformat())
        self.G.add_node(vid, node_type="victim", loss_inr=loss_inr,
                        first_seen=datetime.now().isoformat())
        self.G.add_edge(pid, vid, relationship="CALLED", confidence=1.0)

        if transferred_to_account:
            aid = f"account_{transferred_to_account[:8]}"
            if aid not in self.G:
                self.G.add_node(aid, node_type="mule_account", risk_score=0.6)
            self.G.add_edge(vid, aid, relationship="TRANSFERRED_TO")

        return self.query_context(pid)

    def query_context(self, node_id: str, depth: int = 2) -> dict:
        """Return neighbourhood context for a node."""
        if node_id not in self.G:
            return {"found": False, "node_id": node_id}

        neighbours = list(nx.ego_graph(self.G, node_id, radius=depth).nodes(data=True))
        edges = list(nx.ego_graph(self.G, node_id, radius=depth).edges(data=True))

        victims = [n for n, d in neighbours if d.get("node_type") == "victim"]
        mules = [n for n, d in neighbours if d.get("node_type") == "mule_account"]
        scammers = [n for n, d in neighbours if d.get("node_type") == "scammer"]
        total_loss = sum(d.get("loss_inr", 0) for _, d in neighbours if d.get("node_type") == "victim")

        node_risk = self.G.nodes[node_id].get("risk_score", 0.5)
        connected_risk = max((self.G.nodes[n].get("risk_score", 0) for n, _ in neighbours), default=0)
        composite_risk = round(max(node_risk, connected_risk * 0.8), 3)

        return {
            "found": True,
            "node_id": node_id,
            "node_type": self.G.nodes[node_id].get("node_type"),
            "composite_risk_score": composite_risk,
            "neighbourhood_size": len(neighbours),
            "victim_count": len(victims),
            "mule_accounts": mules,
            "scammer_nodes": scammers,
            "total_reported_loss_inr": total_loss,
            "is_known_campaign": len(scammers) > 0 or composite_risk > 0.75,
            "edges": [{"src": s, "tgt": t, "rel": d.get("relationship")} for s, t, d in edges[:20]],
        }

    def get_high_risk_clusters(self, min_victims: int = 2) -> list[CampaignCluster]:
        """Identify fraud campaign clusters via connected component analysis."""
        undirected = self.G.to_undirected()
        clusters = []
        for component in nx.connected_components(undirected):
            subgraph = self.G.subgraph(component)
            victims = [n for n, d in subgraph.nodes(data=True) if d.get("node_type") == "victim"]
            if len(victims) < min_victims:
                continue
            mules = [n for n, d in subgraph.nodes(data=True) if d.get("node_type") == "mule_account"]
            scammers = [n for n, d in subgraph.nodes(data=True) if d.get("node_type") == "scammer"]
            total_loss = sum(subgraph.nodes[v].get("loss_inr", 0) for v in victims)
            risk = "CRITICAL" if total_loss > 500000 else "HIGH" if total_loss > 100000 else "MEDIUM"
            clusters.append(CampaignCluster(
                cluster_id=hashlib.md5(str(sorted(component)).encode()).hexdigest()[:8],
                node_count=len(component),
                victim_count=len(victims),
                scammer_nodes=scammers,
                mule_accounts=mules,
                total_reported_loss_inr=total_loss,
                first_complaint="2024-09-01",
                last_complaint=datetime.now().strftime("%Y-%m-%d"),
                risk_level=risk,
            ))
        return sorted(clusters, key=lambda c: c.total_reported_loss_inr, reverse=True)


# ── Neo4j connector (production) ─────────────────────────────────────────────

class Neo4jFraudGraph:
    """
    Production Neo4j graph connector.
    Requires NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD env vars.
    """

    def __init__(self, uri: str, user: str, password: str):
        if not HAS_NEO4J:
            raise ImportError("pip install neo4j")
        self.driver = GraphDatabase.driver(uri, auth=(user, password))
        self._init_schema()

    def _init_schema(self):
        with self.driver.session() as session:
            session.run("CREATE CONSTRAINT IF NOT EXISTS FOR (n:FraudNode) REQUIRE n.node_id IS UNIQUE")
            session.run("CREATE INDEX IF NOT EXISTS FOR (n:FraudNode) ON (n.node_type)")
            session.run("CREATE INDEX IF NOT EXISTS FOR (n:FraudNode) ON (n.risk_score)")

    def add_case(self, phone_number: str, victim_id: str,
                 transferred_to_account: Optional[str] = None,
                 loss_inr: float = 0.0) -> dict:
        with self.driver.session() as session:
            session.run("""
                MERGE (p:FraudNode {node_id: $phone_id, node_type: 'phone_number'})
                ON CREATE SET p.first_seen = datetime(), p.report_count = 1
                ON MATCH SET p.report_count = p.report_count + 1
                MERGE (v:FraudNode {node_id: $victim_id, node_type: 'victim'})
                ON CREATE SET v.first_seen = datetime(), v.loss_inr = $loss_inr
                MERGE (p)-[:CALLED]->(v)
            """, phone_id=f"phone_{phone_number}", victim_id=f"victim_{victim_id}",
                        loss_inr=loss_inr)

            if transferred_to_account:
                session.run("""
                    MERGE (a:FraudNode {node_id: $account_id, node_type: 'mule_account'})
                    ON CREATE SET a.first_seen = datetime(), a.risk_score = 0.6
                    MATCH (v:FraudNode {node_id: $victim_id})
                    MERGE (v)-[:TRANSFERRED_TO]->(a)
                """, account_id=f"account_{transferred_to_account}",
                            victim_id=f"victim_{victim_id}")

        return self.query_context(f"phone_{phone_number}")

    def query_context(self, node_id: str) -> dict:
        with self.driver.session() as session:
            result = session.run("""
                MATCH (n:FraudNode {node_id: $node_id})
                OPTIONAL MATCH (n)-[*1..2]-(neighbour)
                RETURN n, collect(distinct neighbour) as neighbours
            """, node_id=node_id)
            record = result.single()
            if not record:
                return {"found": False, "node_id": node_id}
            neighbours = record["neighbours"]
            victims = [nb for nb in neighbours if nb.get("node_type") == "victim"]
            return {
                "found": True,
                "node_id": node_id,
                "victim_count": len(victims),
                "neighbourhood_size": len(neighbours),
            }

    def close(self):
        self.driver.close()


# ── Factory ───────────────────────────────────────────────────────────────────

def get_graph(neo4j_uri: Optional[str] = None,
              neo4j_user: Optional[str] = None,
              neo4j_password: Optional[str] = None):
    """Returns Neo4j graph if credentials provided, else in-memory demo graph."""
    if neo4j_uri and neo4j_user and neo4j_password and HAS_NEO4J:
        return Neo4jFraudGraph(neo4j_uri, neo4j_user, neo4j_password)
    return InMemoryFraudGraph()


# ── Demo ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    graph = get_graph()

    print("=== Known phone number query ===")
    ctx = graph.query_context("phone_+91-11-9876")
    print(json.dumps(ctx, indent=2, default=str))

    print("\n=== Adding new case ===")
    ctx2 = graph.add_case(
        phone_number="+91-11-9876",
        victim_id="new_victim_abc",
        transferred_to_account="SBI_4421",
        loss_inr=75000
    )
    print(f"Victims now: {ctx2['victim_count']}")
    print(f"Composite risk: {ctx2['composite_risk_score']}")
    print(f"Is known campaign: {ctx2['is_known_campaign']}")

    print("\n=== High risk clusters ===")
    for cluster in graph.get_high_risk_clusters():
        print(f"Cluster {cluster.cluster_id}: {cluster.victim_count} victims, "
              f"Rs {cluster.total_reported_loss_inr:,.0f} loss, {cluster.risk_level}")
