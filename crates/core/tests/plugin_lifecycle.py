"""Run only the generic lifecycle with dummy resources, without importing GDB."""

import ast
from pathlib import Path
import traceback
import unittest


def lifecycle(messages):
    path = Path(__file__).resolve().parents[1] / "src" / "plugins.py"
    module = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names = {"Plugin", "last_error", "activate", "register", "_remove", "_dispose"}
    module.body = [node for node in module.body if getattr(node, "name", None) in names]
    namespace = dict(_REGISTRY={}, _ACTIVE={}, traceback=traceback,
                     emit=lambda pid, text: messages.append((pid, text)))
    exec(compile(module, str(path), "exec"), namespace)
    return namespace


class LifecycleTest(unittest.TestCase):
    def setUp(self):
        self.messages = []
        self.manager = lifecycle(self.messages)
        self.live = set()
        self.removed = []
        live, removed = self.live, self.removed

        class Resource:
            def __init__(self):
                live.add(self)

            def delete(self):
                live.remove(self)

        @self.manager["register"]
        class Dummy(self.manager["Plugin"]):
            id = "dummy"
            failure = None

            def install(self):
                if self.failure == "before":
                    raise ValueError("before")
                self.track(Resource())
                self._pending.add(Resource())
                if self.failure:
                    raise ValueError("after")

            def teardown(self):
                removed.append(self)
                if self.failure == "cleanup":
                    raise RuntimeError("cleanup")

        self.dummy = Dummy
        self.activate = self.manager["activate"]

    def test_failures_before_and_after_first_resource(self):
        for failure in ("before", "after", "after", "after"):
            self.dummy.failure = failure
            self.assertEqual(self.activate(["dummy"]), [])
            self.assertFalse(self.manager["_ACTIVE"])
            self.assertFalse(self.live)
            self.assertIn("install failed: ValueError: " + failure, self.messages[-1][1])
        self.assertEqual(len(self.removed), 4)
        self.dummy.failure = None
        for _ in range(2):
            self.assertEqual(self.activate(["dummy"]), ["dummy"])
            self.assertEqual(len(self.live), 2)
        self.activate([])
        self.assertFalse(self.live)
        self.assertEqual(len(self.removed), 6)

    def test_cleanup_error_preserves_install_error(self):
        self.dummy.failure = "cleanup"
        self.assertEqual(self.activate(["dummy"]), [])
        self.assertFalse(self.live)
        self.assertFalse(self.manager["_ACTIVE"])
        self.assertIn("cleanup failed: RuntimeError: cleanup", self.messages[0][1])
        self.assertIn("install failed: ValueError: after", self.messages[1][1])


if __name__ == "__main__":
    unittest.main()
