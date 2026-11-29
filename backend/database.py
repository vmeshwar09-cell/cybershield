
import json
import os
from dotenv import load_dotenv
from neo4j import GraphDatabase

load_dotenv()

URI = os.getenv("NEO4J_URI")
USER = os.getenv("NEO4J_USER")
PASSWORD = os.getenv("NEO4J_PASSWORD")

driver = (
    GraphDatabase.driver(URI, auth=(USER, PASSWORD))
    if URI and USER and PASSWORD
    else None
)

alerts_store = {}
alerts_by_indicator = {}
database_available = False


# CHECK DATABASE CONNECTION
def check_connection():
    global database_available
    if driver is None:
        database_available = False
        return False
    try:
        driver.verify_connectivity()
        database_available = True
        return True
    except Exception:
        database_available = False
        raise


# CREATE DATABASE CONSTRAINT
def create_constraints():
    if driver is None:
        return

    query = """
    CREATE CONSTRAINT indicator_unique IF NOT EXISTS
    FOR (i:Indicator)
    REQUIRE (i.type, i.value) IS UNIQUE
    """

    with driver.session() as session:
        session.run(query)


# SAVE SECURITY ALERT
def save_alert(alert, user_id="default"):
    global alerts_store
    alert["user_id"] = user_id or "default"
    if not database_available:
        alerts_store[alert["id"]] = alert
        for indicator in alert["indicators"]:
            key = (indicator["type"], indicator["value"])
            alerts_by_indicator.setdefault(key, set()).add(alert["id"])
        return

    query = """
    MERGE (a:Alert {id: $id})
    SET a.type = $type,
        a.description = $description,
        a.created_at = $created_at,
        a.severity = $severity,
        a.verdict = $verdict,
        a.threat_intel_json = $threat_intel_json,
        a.user_id = $user_id

    WITH a
    UNWIND $indicators AS item

    MERGE (i:Indicator {
        type: item.type,
        value: item.value
    })

    MERGE (a)-[:CONTAINS]->(i)

    """

    with driver.session() as session:
        session.run(
            query,
            id=alert["id"],
            type=alert["type"],
            description=alert["description"],
            created_at=alert["created_at"],
            severity=alert["severity"],
            verdict=alert["verdict"],
            threat_intel_json=json.dumps(alert["threat_intel"]),
            indicators=alert["indicators"],
            user_id=alert["user_id"]
        )


def save_analysis_result(alert_id, report, related):
    if not database_available:
        if alert_id in alerts_store:
            alerts_store[alert_id]["report"] = report
            alerts_store[alert_id]["related"] = related
        return

    query = """
    MATCH (a:Alert {id: $id})
    SET a.report = $report,
        a.related_count = $related_count
    """

    with driver.session() as session:
        session.run(
            query,
            id=alert_id,
            report=report,
            related_count=len(related)
        )


def get_alerts(user_id=None):
    if not database_available:
        all_alerts = list(alerts_store.values())
        if user_id:
            all_alerts = [a for a in all_alerts if a.get("user_id") == user_id]
        return sorted(
            all_alerts,
            key=lambda alert: alert["created_at"],
            reverse=True
        )

    query = """
    MATCH (a:Alert)
    WHERE $user_id IS NULL OR a.user_id = $user_id
    OPTIONAL MATCH (a)-[:CONTAINS]->(i:Indicator)
    RETURN a.id AS id,
           a.type AS type,
           a.description AS description,
           a.severity AS severity,
           a.verdict AS verdict,
           a.threat_intel_json AS threat_intel_json,
           a.created_at AS created_at,
           a.report AS report,
           a.related_count AS related_count,
           a.user_id AS user_id,
           collect(DISTINCT {type: i.type, value: i.value}) AS indicators
    ORDER BY a.created_at DESC
    """

    with driver.session() as session:
        alerts = []
        for record in session.run(query, user_id=user_id):
            alert = {
                **dict(record),
                "threat_intel": json.loads(record["threat_intel_json"])
                if record["threat_intel_json"]
                else {},
                "indicators": [
                    indicator
                    for indicator in record["indicators"]
                    if indicator["type"] is not None
                ],
                "related": []
            }
            alert.pop("threat_intel_json", None)
            alerts.append(alert)
        return alerts


# FIND RELATED ALERTS
def find_related(alert_id):
    if not database_available:
        current = alerts_store.get(alert_id)
        if not current:
            return []

        matches = {}
        for indicator in current["indicators"]:
            key = (indicator["type"], indicator["value"])
            for other_id in alerts_by_indicator.get(key, set()):
                if other_id == alert_id:
                    continue
                matches.setdefault(other_id, set()).add(indicator["value"])

        related = []
        for other_id, shared_indicators in matches.items():
            other = alerts_store.get(other_id)
            if other:
                related.append({
                    "alert_id": other_id,
                    "alert_type": other["type"],
                    "shared_indicators": sorted(shared_indicators),
                    "matches": len(shared_indicators)
                })

        return sorted(
            related,
            key=lambda item: item["matches"],
            reverse=True
        )

    query = """
    MATCH (a:Alert {id: $id})-[:CONTAINS]->(i:Indicator)
          <-[:CONTAINS]-(other:Alert)

    WHERE other.id <> a.id

    RETURN other.id AS alert_id,
           other.type AS alert_type,
           collect(DISTINCT i.value) AS shared_indicators,
           count(DISTINCT i) AS matches

    ORDER BY matches DESC
    """

    with driver.session() as session:

        result = session.run(query, id=alert_id)

        return [
            dict(record)
            for record in result
        ]


# CLOSE DATABASE
def close_connection():
    driver.close()
