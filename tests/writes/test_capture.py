import pickle
import unittest
from uuid import UUID

from write_diff import background_rows


class BackgroundCaptureTests(unittest.TestCase):
    def test_ipc_dispatch_across_capture_windows(self):
        ipc_id = UUID("b873ec91-b97e-48c6-841d-99394cf0787f")
        request_id = UUID("fcde00b0-faab-44a9-a7d6-7a51ddbdee61")
        ipc_events, ipc_tasks = set(), set()

        def event(event_id, agent):
            return {
                "tbl": "authentik_events_event", "op": "INSERT", "old": None,
                "new": {"event_uuid": str(event_id), "context": {"http_request": {"user_agent": agent}}},
            }

        def task(event_id, message_id):
            return {
                "tbl": "authentik_tasks_task", "op": "INSERT", "old": None,
                "new": {
                    "actor_name": "authentik.events.tasks.event_trigger_dispatch",
                    "message": "\\x" + pickle.dumps((event_id,), protocol=5).hex(),
                    "message_id": message_id,
                },
            }

        def log(task_id):
            return {
                "tbl": "authentik_tasks_tasklog", "op": "INSERT", "old": None,
                "new": {"task_id": task_id},
            }

        self.assertEqual(background_rows(
            [event(ipc_id, "goauthentik.io/ipc/poll"), event(request_id, "test client")], ipc_events, ipc_tasks,
        ), {0})
        self.assertEqual(background_rows(
            [task(ipc_id, "ipc-task"), task(request_id, "request-task")], ipc_events, ipc_tasks,
        ), {0})
        self.assertEqual(background_rows(
            [log("ipc-task"), log("request-task")], ipc_events, ipc_tasks,
        ), {0})
