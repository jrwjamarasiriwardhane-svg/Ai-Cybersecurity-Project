import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException

import app.config as config
import app.database.database as db
from app.ai.anomaly_detector import analyze_behavioral_anomalies
from app.ai.evals import run_ai_evals
from app.ai.investigator import answer_soc_question, investigate_alert
from app.ai.ml_model import ml_anomaly_model
from app.ai.rag_knowledge import rag_store
from app.ai.simulator import run_simulation
from app.detection.alert_service import list_alerts, run_detection
from app.detection.engine import (
    detect_invalid_user_enumeration,
    detect_sudo_privilege_abuse,
    detect_suspicious_process_creation,
)
from app.security import (
    SlidingWindowRateLimiter,
    authenticate_user,
    create_jwt_token,
    decode_jwt_token,
    resolve_principal,
)


class SentinelAIEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_db = os.path.join(self.temp_dir.name, "test_sentinelai.db")
        self.orig_config_db = config.DB_PATH
        self.orig_db_path = db.DB_PATH
        config.DB_PATH = self.test_db
        db.DB_PATH = self.test_db
        db.init_db()

    def tearDown(self):
        config.DB_PATH = self.orig_config_db
        db.DB_PATH = self.orig_db_path
        self.temp_dir.cleanup()

    def test_new_detection_rules(self):
        now = datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc)
        sudo_events = [
            {
                "id": 1,
                "timestamp": now.isoformat(),
                "event_type": "linux.sudo_command",
                "host": "prod-01",
                "username": "deploy",
                "src_ip": "10.0.0.5",
                "message": "sudo: deploy : COMMAND=/bin/cat /etc/shadow",
                "raw": "",
            }
        ]
        self.assertGreaterEqual(len(detect_sudo_privilege_abuse(sudo_events)), 1)

        lolbin_events = [
            {
                "id": 2,
                "timestamp": now.isoformat(),
                "event_type": "windows.process_created",
                "host": "WIN-01",
                "username": "j.silva",
                "src_ip": "10.0.0.9",
                "message": "powershell.exe -EncodedCommand SQBFAFgA",
                "raw": "",
            }
        ]
        proc_alerts = detect_suspicious_process_creation(lolbin_events)
        self.assertEqual(len(proc_alerts), 1)
        self.assertEqual(proc_alerts[0]["rule_id"], "DET-005")

        invalid_events = [
            {
                "id": 10 + i,
                "timestamp": (now + timedelta(seconds=i * 10)).isoformat(),
                "event_type": "linux.ssh_invalid_user",
                "host": "gw-01",
                "username": f"guest{i}",
                "src_ip": "45.155.205.91",
                "message": "Invalid user",
            }
            for i in range(4)
        ]
        enum_alerts = detect_invalid_user_enumeration(invalid_events)
        self.assertEqual(len(enum_alerts), 1)
        self.assertEqual(enum_alerts[0]["rule_id"], "DET-006")

    def test_ml_model_hybrid_rag_and_evals_suite(self):
        ml_metrics = ml_anomaly_model.evaluate()
        self.assertGreaterEqual(ml_metrics["f1_score"], 0.85)
        self.assertGreaterEqual(ml_metrics["roc_auc"], 0.90)

        # Hybrid RAG should retrieve semantic query accurately
        hits = rag_store.search("ransomware deleting backups", top_k=3)
        self.assertEqual(hits[0]["id"], "RB-T1490")
        self.assertIn("rrf_score", hits[0])
        self.assertIn("vector_score", hits[0])

        evals = run_ai_evals()
        self.assertGreaterEqual(evals["rag_retrieval"]["recall_at_3"], 0.85)
        self.assertGreaterEqual(evals["rag_retrieval"]["mrr"], 0.75)

    def test_jwt_auth_rbac_and_rate_limiter(self):
        user = authenticate_user(config.DEFAULT_ANALYST_USER, config.DEFAULT_ANALYST_PASSWORD)
        self.assertIsNotNone(user)
        token = create_jwt_token(user["username"], user["role"])
        decoded = decode_jwt_token(token)
        self.assertEqual(decoded["sub"], user["username"])
        self.assertEqual(decoded["role"], "analyst")

        # Collector ingest key works only when allow_ingest_key=True
        principal = resolve_principal(
            x_api_key=config.INGEST_API_KEY,
            allowed_roles=("admin", "analyst", "collector"),
            allow_ingest_key=True,
        )
        self.assertEqual(principal.role, "collector")
        with self.assertRaises(HTTPException):
            resolve_principal(x_api_key=config.INGEST_API_KEY, allow_ingest_key=False)

        limiter = SlidingWindowRateLimiter()
        limiter.check("test:127.0.0.1", max_requests=2, window_seconds=60)
        limiter.check("test:127.0.0.1", max_requests=2, window_seconds=60)
        with self.assertRaises(HTTPException) as ctx:
            limiter.check("test:127.0.0.1", max_requests=2, window_seconds=60)
        self.assertEqual(ctx.exception.status_code, 429)

    def test_simulation_ml_rag_and_ai_investigation_flow(self):
        sim_result = run_simulation("ssh_brute_compromise", auto_detect=True)
        self.assertEqual(sim_result["events_injected"], 8)
        self.assertGreaterEqual(sim_result["detection"]["alerts_saved"], 2)

        alerts = list_alerts(limit=50)
        self.assertGreaterEqual(len(alerts), 2)

        events = db.list_events(limit=100)
        anomaly_report = analyze_behavioral_anomalies(events)
        self.assertEqual(anomaly_report["total_events_profiled"], 8)
        top_entity = anomaly_report["anomalies"][0]
        self.assertEqual(top_entity["entity"], "185.220.101.42")
        self.assertGreaterEqual(top_entity["anomaly_score"], 50)
        self.assertIn("iforest_score", top_entity)

        target_alert = alerts[0]
        investigation = investigate_alert(target_alert["id"])
        self.assertIsNotNone(investigation)
        self.assertEqual(investigation["alert_id"], target_alert["id"])
        self.assertEqual(investigation["approval_status"], "pending_approval")
        self.assertTrue(len(investigation["cited_event_ids"]) >= 1)
        self.assertTrue(len(investigation["containment_actions"]) >= 1)

        # Verify grounding eval shows 100% citation precision and 0 hallucinations
        evals = run_ai_evals()
        self.assertEqual(evals["agent_grounding"]["investigations_audited"], 1)
        self.assertEqual(evals["agent_grounding"]["citation_precision"], 1.0)
        self.assertEqual(evals["agent_grounding"]["hallucinated_citations"], 0)

        copilot = answer_soc_question("Investigate 185.220.101.42")
        self.assertIn("185.220.101.42", copilot["answer"])
        self.assertTrue(len(copilot["cited_event_ids"]) >= 1)

        updated_inv = db.update_investigation_approval(target_alert["id"], "approved", "Lead Analyst")
        self.assertEqual(updated_inv["approval_status"], "approved")

        rerun = run_detection()
        self.assertEqual(rerun["alerts_saved"], 0)
        self.assertGreaterEqual(rerun["duplicates_skipped"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
