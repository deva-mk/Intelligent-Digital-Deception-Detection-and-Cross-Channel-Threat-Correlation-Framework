"""Cross-channel campaign correlation.

Groups analyses that share indicators (domains, URLs, phones, emails, brands)
and/or have highly similar message text into possible campaigns. Every grouping
carries explicit evidence and a confidence value; nothing is claimed as proof
of the same attacker.
"""
import networkx as nx
from difflib import SequenceMatcher
from datetime import datetime

SIMILARITY_THRESHOLD = 0.78
MIN_SHARED_INDICATORS = 1


def _indicators_of(analysis_indicators):
    return {
        i["value"].lower()
        for i in (analysis_indicators or [])
        if isinstance(i, dict)
        and i.get("type") in ("url", "domain", "phone", "email")
        and i.get("value")
    }


def _text_similarity(a, b):
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a[:800].lower(), b[:800].lower()).ratio()


def build_relationships(analyses):
    """analyses: list of serialized analyses (with indicators + submitted_content).

    Returns graph edges: [{"source", "target", "label", "confidence", "evidence"}]
    between analysis nodes and their related indicators/campaigns.
    """
    graph = nx.Graph()
    edges = []
    for analysis in analyses:
        node = f"analysis-{analysis['id']}"
        graph.add_node(node)
        for indicator in analysis.get("indicators", []):
            ind_node = f"{indicator['type']}-{indicator['value'].lower()}"
            graph.add_node(ind_node)
            graph.add_edge(node, ind_node, label=f"contains {indicator['type']}", weight=1.0)

    # Pairwise similarity edges
    items = list(analyses)
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            a, b = items[i], items[j]
            shared = _indicators_of(a) & _indicators_of(b)
            similarity = _text_similarity(a.get("submitted_content", ""),
                                          b.get("submitted_content", ""))
            evidence, confidence, label = [], 0.0, None
            if len(shared) >= MIN_SHARED_INDICATORS:
                evidence.append("Shared indicators: " + ", ".join(sorted(shared)[:5]))
                confidence = min(0.90, 0.50 + 0.15 * len(shared))
                label = "Shares indicators"
            if similarity >= SIMILARITY_THRESHOLD:
                evidence.append(f"Message text similarity: {similarity:.0%}")
                confidence = max(confidence, round(similarity * 0.85, 2))
                label = label or "Similar message"
            if label:
                edges.append({"source": f"analysis-{a['id']}", "target": f"analysis-{b['id']}",
                              "label": label, "confidence": confidence,
                              "evidence": " | ".join(evidence)})
                graph.add_edge(f"analysis-{a['id']}", f"analysis-{b['id']}", weight=confidence)
    return edges, graph


def assign_campaigns(analyses, db_session, Campaign, CampaignRelationship, Analysis):
    """Create/update campaigns from the relationship graph, persisting them."""
    edges, graph = build_relationships(analyses)
    components = [c for c in nx.connected_components(graph)
                  if len([n for n in c if n.startswith("analysis-")]) >= 2]
    results = []
    for component in components:
        analysis_nodes = sorted(n for n in component if n.startswith("analysis-"))
        ids = [int(n.split("-")[1]) for n in analysis_nodes]
        rel_edges = [e for e in edges
                     if e["source"] in component and e["target"] in component]
        if not rel_edges:
            continue
        confidence = round(sum(e["confidence"] for e in rel_edges) / len(rel_edges), 3)
        campaign_ids = {db_session.query(Analysis).get(i).campaign_id
                        for i in ids if db_session.query(Analysis).get(i)}
        campaign_ids.discard(None)
        if campaign_ids:
            campaign = db_session.query(Campaign).get(campaign_ids.pop())
        else:
            organization_id = next(
                (a.get("organization_id") for a in analyses if a.get("id") in ids), None)
            campaign_count = db_session.query(Campaign).filter(
                Campaign.organization_id == organization_id).count()
            campaign = Campaign(name=f"CAMPAIGN-{campaign_count + 1:04d}",
                                description="Possible coordinated scam campaign grouped by "
                                            "shared indicators and message similarity.",
                                confidence=confidence,
                                organization_id=organization_id)
            db_session.add(campaign)
            db_session.flush()
        for e in rel_edges:
            db_session.add(CampaignRelationship(
                campaign_id=campaign.id,
                analysis_id=int(e["source"].split("-")[1]),
                evidence=f"{e['label']} ({e['confidence']:.2f}): {e['evidence']}",
                confidence=e["confidence"]))
        for i in ids:
            analysis = db_session.query(Analysis).get(i)
            analysis.campaign_id = campaign.id
        first = min((a for a in analyses if a["id"] in ids), key=lambda a: a["created_at"])
        last = max((a for a in analyses if a["id"] in ids), key=lambda a: a["created_at"])
        campaign.confidence = max(campaign.confidence, confidence)
        campaign.first_seen = datetime.fromisoformat(first["created_at"].replace("Z", "+00:00")).replace(tzinfo=None)
        campaign.last_seen = datetime.fromisoformat(last["created_at"].replace("Z", "+00:00")).replace(tzinfo=None)
        results.append({"id": campaign.id, "name": campaign.name,
                        "analysis_ids": ids, "confidence": confidence,
                        "evidence": [e["evidence"] for e in rel_edges]})
    db_session.commit()
    return results
