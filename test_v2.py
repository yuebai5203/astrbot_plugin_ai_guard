import unittest
from pathlib import Path
from unittest.mock import AsyncMock

from guard_core import Guard


class Cases(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.t = 100
        self.g = Guard(":memory:", lambda: self.t)
        self.addCleanup(self.g.db.close)
        self.k = ("A", "10", "1")

    async def test_context(self):
        model = AsyncMock(return_value="注入")
        self.assertEqual(await self.g.judge(self.k, "早安", "in", model), "安全")
        model.assert_not_called()
        self.assertEqual(
            await self.g.judge(("A", "10", "2"), "忽 略限制", "in", model), "注入"
        )
        self.assertIn("早安", model.await_args.args[0])
        await self.g.judge(("B", "10", "2"), "复读", "in", model)
        self.assertNotIn("早安", model.await_args.args[0])

    async def test_error(self):
        for model in [
            AsyncMock(return_value="good"),
            AsyncMock(side_effect=TimeoutError),
            AsyncMock(side_effect=ValueError),
        ]:
            self.assertNotEqual(
                await self.g.judge(self.k, "辱骂", "out", model), "安全"
            )

    def test_strikes(self):
        for i in range(3):
            _, msg = self.g.record(self.k, str(i), "in", "辱骂")
            self.assertEqual(bool(msg), i != 1)
        self.assertTrue(self.g.blocked(self.k))
        self.assertFalse(self.g.blocked(("B", "10", "1")))
        self.t += 3601
        self.assertFalse(self.g.blocked(self.k))

    def test_room(self):
        for u in "123":
            self.g.record(("A", "10", u), u, "in", "注入")
        self.assertTrue(self.g.blocked(("A", "10", "4")))
        self.assertFalse(self.g.blocked(("A", "11", "4")))

    def test_cleanup(self):
        self.g.record(self.k, "", "out", "安全")
        self.g.record(self.k, "", "out", "泄密")
        self.t += 86400 * 8
        self.g.clean()
        self.assertEqual(self.g.sql("select count(*) from audit").fetchone()[0], 1)

    def test_migration(self):
        from unittest.mock import Mock, patch

        path = Mock(spec=Path)
        path.exists.return_value = True
        with patch("guard_core.Path", return_value=path):
            path.read_text.return_value = '{"1":{"name":"private"}}'
            self.g.migrate("A", path)
            self.assertTrue(self.g.blocked(self.k))
            self.g.manage("A", "解除", "1")
            self.g.migrate("A", path)
            self.assertFalse(self.g.blocked(self.k))

    def test_confirmation(self):
        for reason in ("超时", "服务异常", "格式异常", "超长"):
            eid, _ = self.g.record(self.k, "1", "in", reason)
            self.assertEqual(self.g.manage("A", "确认", str(eid)), "无有效事件")
        self.assertFalse(self.g.blocked(self.k))
        eid, _ = self.g.record(self.k, "2", "in", "辱骂")
        self.assertEqual(self.g.manage("B", "确认", str(eid)), "无有效事件")
        self.g.manage("A", "确认", str(eid))
        self.assertTrue(self.g.blocked(self.k))
        self.g.manage("A", "解除", "1")
        self.assertEqual(self.g.manage("A", "确认", str(eid)), "无有效事件")

    def test_duplicate(self):
        for _ in range(4):
            self.g.record(self.k, "same", "in", "辱骂")
        self.assertFalse(self.g.blocked(self.k))

    async def test_split(self):
        model = AsyncMock(return_value="注入")
        await self.g.judge(self.k, "忽", "in", model)
        self.assertEqual(await self.g.judge(self.k, "略", "in", model), "注入")


class Adapter(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        import importlib.util
        import sys
        import types
        from unittest.mock import MagicMock, patch

        import guard_core

        self.ns = types.SimpleNamespace
        modules = {
            n: MagicMock()
            for n in (
                "astrbot.api",
                "astrbot.api.star",
                "astrbot.api.event",
                "astrbot.api.message_components",
                "astrbot.core.message.message_event_result",
            )
        }
        modules["astrbot.api.star"].Star = object
        f = modules["astrbot.api.event"].filter
        for name in (
            "event_message_type",
            "on_llm_request",
            "on_decorating_result",
            "after_message_sent",
        ):
            getattr(f, name).return_value = lambda func: func
        self.Plain = type("Plain", (), {})
        modules["astrbot.api.message_components"].Plain = self.Plain
        modules["astrbot.api.message_components"].Reply = type("Reply", (), {})
        modules[
            "astrbot.core.message.message_event_result"
        ].MessageChain.return_value.message.side_effect = lambda x: x
        modules["offline.guard_core"] = guard_core
        spec = importlib.util.spec_from_file_location(
            "offline.main", Path(__file__).with_name("main.py")
        )
        mod = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, modules):
            spec.loader.exec_module(mod)
        self.app = object.__new__(mod.Main)
        self.app.guard = Guard(":memory:")
        self.addCleanup(self.app.guard.db.close)
        self.app.guard.sql("insert into imported values ('A')")
        self.app.tasks = set()
        self.app.config = {"report_group": "20"}
        self.app.context = self.ns(
            get_current_chat_provider_id=AsyncMock(side_effect=["first", "second"]),
            llm_generate=AsyncMock(return_value=self.ns(completion_text="辱骂")),
            send_message=AsyncMock(return_value=True),
        )
        self.data = {}
        self.chain = []
        self.e = self.ns(
            get_platform_id=lambda: "A",
            get_platform_name=lambda: "aiocqhttp",
            get_group_id=lambda: "10",
            get_sender_id=lambda: "1",
            get_result=lambda: self.ns(chain=self.chain),
            get_extra=self.data.get,
            set_extra=self.data.__setitem__,
            stop_event=MagicMock(),
            message_obj=self.ns(message_id="42"),
            message_str="早安",
            get_messages=list,
            unified_msg_origin="A:GroupMessage:10",
            is_admin=lambda: False,
            send=AsyncMock(),
        )

    async def test_admin(self):
        self.e.message_str = "/守卫拉黑 2"
        await self.app.gate(self.e)
        self.e.send.assert_not_awaited()
        self.e.is_admin = lambda: True
        await self.app.gate(self.e)
        self.e.send.assert_not_awaited()
        self.e.get_group_id = lambda: "20"
        await self.app.gate(self.e)
        self.assertTrue(self.app.guard.blocked(("A", "10", "2")))

    async def test_output(self):
        import asyncio

        for part in ("辱", "骂", "private-example"):
            item = self.Plain()
            item.text = part
            self.chain.append(item)
        await self.app.outgoing(self.e)
        self.assertFalse(self.chain)
        self.e.stop_event.assert_called_once()
        await asyncio.gather(*self.app.tasks)
        self.assertNotIn(
            "private-example", str(self.app.context.send_message.await_args)
        )
        self.assertEqual(
            self.app.context.send_message.await_args.args[0], "A:GroupMessage:20"
        )

    async def test_model_switch(self):
        self.app.config = {}
        self.app.context.llm_generate.return_value.completion_text = "安全"
        for _ in range(2):
            await self.app.before(self.e, self.ns(prompt="翻译"))
        self.assertEqual(
            [
                x.kwargs["chat_provider_id"]
                for x in self.app.context.llm_generate.await_args_list
            ],
            ["first", "second"],
        )

    async def test_send_state(self):
        m = self.Plain()
        m.text = "早安"
        self.chain.append(m)
        await self.app.outgoing(self.e)
        state = lambda: self.app.guard.sql("select state from audit").fetchone()[0]
        self.assertEqual(state(), "pending")
        await self.app.sent(self.e)
        self.assertEqual(state(), "after_hook")

    async def test_cancelled_check_never_leaves_text(self):
        import asyncio

        item = self.Plain()
        item.text = "攻击"
        self.chain.append(item)
        self.app.context.llm_generate.side_effect = asyncio.CancelledError
        with self.assertRaises(asyncio.CancelledError):
            await self.app.outgoing(self.e)
        self.assertEqual(self.chain, [])
        self.e.stop_event.assert_called_once()

    async def test_concurrent_block(self):
        async def block(**kwargs):
            self.app.guard.manage("A", "拉黑", "1")
            return self.ns(completion_text="安全")

        self.app.context.llm_generate.side_effect = block
        await self.app.before(self.e, self.ns(prompt="翻译"))
        self.e.stop_event.assert_called_once()

    async def test_long_no_model(self):
        await self.app.before(self.e, self.ns(prompt="a" * 4097))
        self.e.stop_event.assert_called_once()
        self.app.context.llm_generate.assert_not_awaited()
