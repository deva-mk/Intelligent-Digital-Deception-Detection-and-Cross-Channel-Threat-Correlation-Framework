"""Cross-channel threat correlation engine.

Connects related threats across URLs, SMS messages, emails, impersonated brands,
domains, IP addresses, phones, and shared indicators of compromise. Every edge
carries documented evidence and a confidence score; no arbitrary groupings are
created without verifiable shared indicators or high textual similarity.
"""
from datetime import datetime
from difflib import SequenceMatcher
import networkx as nx

SIMILARITY_THRESHOLD = 0.76
MIN_SHARED_INDICATORS = 1


def _indicators_by_type(analysis: dict) -> dict[str, set[str]]:
    grouped: dict[str, set[str]] = {
        "url": set(),
        "domain": set(),
        "ip": set(),
        "phone": set(),
        "email": set(),
        "brand": set(),
    }
    for item in analysis.get("indicators", []) or []:
        if isinstance(item, dict) and item.get("value"):
            kind = item.get("type", "")
            if kind in grouped:
                grouped[kind].add(str(item["value"]).lower().strip())
    return grouped


def _text_similarity(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a[:800].lower(), b[:800].lower()).ratio()


def build_relationships(analyses):
    """Build documented cross-channel relationship edges from serialized analyses."""
    graph = nx.Graph()
    edges = []
    items = list(analyses)

    for analysis in items:
        node = f"analysis-{analysis['id']}"
        graph.add_node(node)
        for indicator in analysis.get("indicators", []):
            kind = indicator.get("type")
            val = str(indicator.get("value", "")).lower().strip()
            if not kind or not val:
                continue
            ind_node = f"{kind}-{val}"
            graph.add_node(ind_node)
            graph.add_edge(node, ind_node, label=f"contains {kind}", weight=1.0)

    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            a, b = items[i], items[j]
            ind_a = _indicators_by_type(a)
            ind_b = _indicators_by_type(b)

            shared_urls = sorted(ind_a["url"] & ind_b["url"])
            shared_domains = sorted(ind_a["domain"] & ind_b["domain"])
            shared_ips = sorted(ind_a["ip"] & ind_b["ip"])
            shared_phones = sorted(ind_a["phone"] & ind_b["phone"])
            shared_emails = sorted(ind_a["email"] & ind_b["email"])
            shared_brands = sorted(ind_a["brand"] & ind_b["brand"])

            similarity = _text_similarity(
                a.get("submitted_content", ""),
                b.get("submitted_content", ""),
            )

            evidence, confidence, label = [], 0.0, None
            total_ioc = (
                len(shared_urls) + len(shared_domains) + len(shared_ips)
                + len(shared_phones) + len(shared_emails)
            )

            if shared_urls:
                evidence.append("Repeated URL(s): " + ", ".join(shared_urls[:3]))
                confidence = max(confidence, 0.85)
                label = "Repeated URL"
            if shared_domains:
                evidence.append("Shared domain(s): " + ", ".join(shared_domains[:4]))
                confidence = max(confidence, min(0.88, 0.60 + 0.12 * len(shared_domains)))
                label = label or "Shared domain"
            if shared_ips:
                evidence.append("Common IP infrastructure: " + ", ".join(shared_ips[:4]))
                confidence = max(confidence, 0.82)
                label = label or "Shared IP"
            if shared_phones:
                evidence.append("Shared phone indicator(s): " + ", ".join(shared_phones[:3]))
                confidence = max(confidence, 0.78)
                label = label or "Shared phone"
            if shared_emails:
                evidence.append("Shared email indicator(s): " + ", ".join(shared_emails[:3]))
                confidence = max(confidence, 0.76)
                label = label or "Shared email"
            if shared_brands and (total_ioc >= 1 or similarity >= 0.55):
                evidence.append("Shared impersonated brand(s): " + ", ".join(shared_brands[:3]))
                confidence = max(confidence, 0.72)
                label = label or "Shared brand impersonation"
            elif shared_brands and a.get("analysis_type") != b.get("analysis_type"):
                # Cross-channel brand impersonation across e.g. URL + message
                evidence.append("Cross-channel brand target: " + ", ".join(shared_brands[:3]))
                confidence = max(confidence, 0.64)
                label = label or "Cross-channel brand impersonation"

            if similarity >= SIMILARITY_THRESHOLD:
                evidence.append(f"Message text similarity: {similarity:.0%}")
                confidence = max(confidence, round(similarity * 0.85, 2))
                label = label or "Similar message"

            if total_ioc >= 2 or (total_ioc >= 1 and shared_brands):
                confidence = min(0.95, round(confidence + 0.08, 2))

            if label and evidence:
                if a.get("analysis_type") != b.get("analysis_type"):
                    evidence.append(
                        f"Cross-channel link ({a.get('analysis_type')} ↔ {b.get('analysis_type')})"
                    )
                edges.append({
                    "source": f"analysis-{a['id']}",
                    "target": f"analysis-{b['id']}",
                    "label": label,
                    "confidence": round(confidence, 2),
                    "evidence": " | ".join(evidence),
                })
                graph.add_edge(f"analysis-{a['id']}", f"analysis-{b['id']}", weight=confidence)
    return edges, graph


def assign_campaigns(analyses, db_session, Campaign, CampaignRelationship, Analysis):
    """Create or update campaigns from the relationship graph without duplicating edges."""
    edges, graph = build_relationships(analyses)
    components = [
        c for c in nx.connected_components(graph)
        if len([n for n in c if n.startswith("analysis-")]) >= 2
    ]
    results = []
    for component in components:
        analysis_nodes = sorted(n for n in component if n.startswith("analysis-"))
        ids = [int(n.split("-")[1]) for n in analysis_nodes]
        rel_edges = [
            e for e in edges
            if e["source"] in component and e["target"] in component
        ]
        if not rel_edges:
            continue

        confidence = round(sum(e["confidence"] for e in rel_edges) / len(rel_edges), 3)
        campaign_ids = set()
        for i in ids:
            row = db_session.get(Analysis, i)
            if row and row.campaign_id:
                campaign_ids.add(row.campaign_id)

        if campaign_ids:
            campaign = db_session.get(Campaign, min(campaign_ids))
        else:
            organization_id = next(
                (a.get("organization_id") for a in analyses if a.get("id") in ids), None)
            existing_names = {
                c.name for c in db_session.query(Campaign).filter(
                    Campaign.organization_id == organization_id).all()
            }
            idx = len(existing_names) + 1
            while f"CAMPAIGN-{idx:04d}" in existing_names:
                idx += 1
            campaign = Campaign(
                name=f"CAMPAIGN-{idx:04d}",
                description=(
                    "Possible coordinated scam campaign grouped by shared indicators, "
                    "impersonated brands, or high message similarity."
                ),
                confidence=confidence,
                organization_id=organization_id,
            )
            db_session.add(campaign)
            db_session.flush()

        # Refresh relationships cleanly for this campaign to prevent duplicate rows
        db_session.query(CampaignRelationship).filter(
            CampaignRelationship.campaign_id == campaign.id
        ).delete(synchronize_session=False)

        for e in rel_edges:
            source_id = int(e["source"].split("-")[1])
            target_id = int(e["target"].split("-")[1])
            db_session.add(CampaignRelationship(
                campaign_id=campaign.id,
                analysis_id=source_id,
                evidence=f"{e['label']} ({e['confidence']:.2f}) [SCX-{source_id:06d} ↔ SCX-{target_id:06d}]: {e['evidence']}",
                confidence=e["confidence"],
            ))

        for i in ids:
            analysis = db_session.get(Analysis, i)
            if analysis:
                analysis.campaign_id = campaign.id

        component_analyses = [a for a in analyses if a["id"] in ids and a.get("created_at")]
        if component_analyses:
            first = min(component_analyses, key=lambda a: a["created_at"])
            last = max(component_analyses, key=lambda a: a["created_at"])
            campaign.first_seen = datetime.fromisoformat(
                first["created_at"].replace("Z", "+00:00")).replace(tzinfo=None)
            campaign.last_seen = datetime.fromisoformat(
                last["created_at"].replace("Z", "+00:00")).replace(tzinfo=None)
        campaign.confidence = max(campaign.confidence or 0.0, confidence)

        results.append({
            "id": campaign.id,
            "name": campaign.name,
            "analysis_ids": ids,
            "confidence": confidence,
            "evidence": [e["evidence"] for e in rel_edges],
        })
    db_session.commit()
    return results
