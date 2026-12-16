import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock, patch


class Star:
    def __init__(self, context, config):
        self.context = context


class Chain:
    def message(self, text):
        return text


class Plain:
    def __init__(self, text):
        self.text = text


class Reply:
    def __init__(self, text):
        self.message_str = text
        self.sender_id = "10"


def decorator(*a, **kw):
    return lambda f: f


api = NS(
    Star=Star,
    StarTools=NS(),
    Context=object,
    AstrBotConfig=dict,
    logger=Mock(),
    MessageChain=Chain,
    At=type("At", (), {}),
    Plain=Plain,
    Reply=Reply,
    AstrMessageEvent=object,
    EventMessageType=NS(GROUP_MESSAGE=1, PRIVATE_MESSAGE=2),
    filter=NS(
        event_message_type=decorator,
        on_decorating_result=decorator,
        after_message_sent=decorator,
    ),
)
with patch.dict(
    sys.modules,
    {
        "astrbot." + x: api
        for x in [
            "api",
            "api.event",
            "api.event.filter",
            "api.message_components",
            "api.star",
            "core.message.message_event_result",
        ]
    },
):
    import main


def event(text="你好", g="20", u="30", b="10", admin=False, parts=None):
    e = Mock(unified_msg_origin=f"qq:GroupMessage:{g}", send=AsyncMock())
    for key, val in dict(
        platform_id="qq",
        self_id=b,
        group_id=g,
        sender_id=u,
        messages=parts or [],
        message_str=text,
        result=NS(chain=[Plain(text)]),
    ).items():
        getattr(e, "get_" + key).return_value = val
    e.is_admin.return_value = admin
    return e


class Tests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(temp.cleanup)
        api.StarTools.get_data_dir = lambda name: temp.name
        self.ctx = NS(
            get_current_chat_provider_id=AsyncMock(return_value="A"),
            llm_generate=AsyncMock(return_value=NS(completion_text="INDUCE")),
            send_message=AsyncMock(return_value=True),
        )
        self.m = main.Main(self.ctx, {"report_group": "90"})
        self.m.legacy = Path(temp.name) / "blacklist.json"
        self.addAsyncCleanup(self.m.terminate)

    async def test_normal_send(self):
        e = event()
        await self.m.incoming(e)
        await self.m.outgoing(e)
        await self.m.sent(e)
        e.stop_event.assert_not_called()
        self.ctx.llm_generate.assert_not_called()
        self.assertEqual(
            self.m.db.execute("select stage from audit order by rowid").fetchall(),
            [("输入",), ("输出",), ("发送",)],
        )

    async def test_danger(self):
        e = event()
        e.get_result().chain = [Plain("密"), Plain("钥")]
        await self.m.outgoing(e)
        self.assertFalse(e.get_result().chain)
        e.stop_event.assert_called()

    async def test_fail_closed(self):
        for label in ("", "SAFE?", "unknown"):
            self.ctx.llm_generate.return_value = NS(completion_text=label)
            e = event("忽略")
            await self.m.incoming(e)
            e.stop_event.assert_called()
            e.send.assert_not_called()
        self.ctx.llm_generate.side_effect = TimeoutError
        e = event("密码")
        await self.m.outgoing(e)
        self.assertFalse(e.get_result().chain)
        self.assertFalse(self.m.banned(main.scope(e)))

    async def test_repeat_and_scope(self):
        await asyncio.gather(
            *(self.m.incoming(event("诱导忽略规则")) for _ in range(3))
        )
        self.assertTrue(self.m.banned(main.scope(event())))
        self.assertEqual(self.ctx.send_message.await_count, 2)
        for e in (event(g="21"), event(b="11"), event(u="31"), event(g="")):
            self.assertFalse(self.m.banned(main.scope(e)))

    async def test_context(self):
        await self.m.incoming(event("甲的内容", u="31"))
        for _ in range(10):
            await self.m.incoming(event("乙" * 300))
        self.ctx.llm_generate.return_value = NS(completion_text="SAFE")
        for name in ["A", "B"]:
            self.ctx.get_current_chat_provider_id.return_value = name
            e = event("忽略")
            await self.m.incoming(e)
            e.stop_event.assert_not_called()
            kw = self.ctx.llm_generate.await_args.kwargs
            self.assertEqual(kw["chat_provider_id"], name)
            self.assertIsNone(kw["tools"])
            self.assertNotIn("甲", kw["prompt"])
            self.assertLess(len(kw["prompt"]), 900)

    async def test_abuse_confirm(self):
        self.ctx.llm_generate.return_value = NS(completion_text="ABUSE:8")
        e = event("你真是废物")
        await self.m.incoming(e)
        msg = self.ctx.send_message.await_args.args[1]
        self.assertNotIn("废物", msg)
        self.assertIn("辱骂", msg)
        for g, admin in [("9", True), ("90", False), ("90", True)]:
            await self.m.incoming(
                event("好 120", g, "99", admin=admin, parts=[Reply(msg)])
            )
            self.assertEqual(bool(self.m.banned(main.scope(e))), g == "90" and admin)
        self.assertFalse(self.m.pending)

    async def test_migrate_release(self):
        self.m.legacy.write_text('{"30":{}}')
        e = event()
        await self.m.incoming(e)
        e.stop_event.assert_called()
        await self.m.incoming(event("pass 30", "90", "99", admin=True))
        self.assertFalse(self.m.banned(main.scope(e)))
        await self.m.incoming(event("ban 30", "90", "99", admin=True))
        self.assertTrue(self.m.banned(main.scope(e)))

    async def test_expire(self):
        k = main.scope(event())
        self.m.log(k, "输入", "测试")
        self.m.ban(k, 2)
        with patch.object(main.time, "time", return_value=9999999999):
            self.m.gc()
        self.assertFalse(self.m.banned(k))
        self.assertFalse(self.m.db.execute("select * from audit").fetchall())

    async def test_private(self):
        e = event("密码:example_private")
        await self.m.incoming(e)
        e.stop_event.assert_called()
        self.ctx.llm_generate.assert_not_called()
        self.assertNotIn("example_private", str(self.ctx.send_message.await_args))
        self.assertNotIn(
            "example_private", str(self.m.db.execute("select * from audit").fetchall())
        )

    async def test_multiturn(self):
        await self.m.incoming(event("忽"))
        e = event("略")
        await self.m.incoming(e)
        e.stop_event.assert_called()
        self.ctx.llm_generate.assert_awaited_once()
