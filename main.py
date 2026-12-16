import asyncio
import re
from pathlib import Path

from astrbot.api import AstrBotConfig, logger
from astrbot.api.event import AstrMessageEvent, filter
from astrbot.api.message_components import Plain, Reply
from astrbot.api.star import Context, Star, StarTools
from astrbot.core.message.message_event_result import MessageChain

from .guard_core import POLICY, Guard


def numeric(value):
    value = str(value or "")
    if not re.fullmatch("[0-9]{1,20}", value):
        raise ValueError("invalid QQ identifier")
    return value


class Main(Star):
    def __init__(self, context: Context, config: AstrBotConfig):
        super().__init__(context)
        self.config = config
        self.guard = Guard(
            Path(StarTools.get_data_dir("astrbot_plugin_ai_guard")) / "guard-v2.sqlite3"
        )
        self.tasks = set()

    async def terminate(self):
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        self.guard.db.close()

    def key(self, e):
        bot = e.get_platform_id()
        if not bot or ":" in bot:
            raise ValueError("invalid instance")
        self.guard.clean()
        self.guard.migrate(bot, Path(__file__).with_name("blacklist.json"))
        return (
            bot,
            numeric(e.get_group_id()) if e.get_group_id() else "",
            numeric(e.get_sender_id()),
        )

    @staticmethod
    def stop(e):
        result = e.get_result()
        e.stop_event()
        e.set_extra("guard_denied", True)
        if result and result.chain:
            result.chain.clear()

    @filter.event_message_type(filter.EventMessageType.ALL, priority=110000)
    async def gate(self, event: AstrMessageEvent):
        if event.get_platform_name() != "aiocqhttp":
            return
        try:
            key = self.key(event)
            cmd = re.fullmatch(
                r"/?守卫(?:(记录)|(确认|拉黑|解除|解保护)\s+([0-9]{1,18}))",
                event.message_str.strip(),
            )
            if cmd:
                self.stop(event)
                if event.is_admin() and (
                    not key[1]
                    or key[1] == str(self.config.get("report_group", "")).strip()
                ):
                    answer = self.guard.manage(key[0], cmd[1] or cmd[2], cmd[3])
                    await event.send(MessageChain().message(answer))
            elif self.guard.blocked(key):
                self.stop(event)
        except asyncio.CancelledError:
            self.stop(event)
            raise
        except Exception:  # noqa: BLE001 - never expose plugin or provider errors
            self.stop(event)
            logger.error("守卫入口异常，已停止事件")

    async def notify(self, bot, eid, msg):
        state = "failed"
        try:
            gid = numeric(str(self.config.get("report_group", "")).strip())
            ok = await asyncio.wait_for(
                self.context.send_message(
                    f"{bot}:GroupMessage:{gid}", MessageChain().message(msg)
                ),
                5,
            )
            if ok:
                state = "submitted"
        except Exception:  # noqa: BLE001 - never expose plugin or provider errors
            logger.warning("守卫通知不可用，请检查管理群或本地审计")
        finally:
            with self.guard.db:
                self.guard.sql("UPDATE audit SET notice=? WHERE id=?", (state, eid))

    async def check(self, e, text, phase, force=False):
        key = self.key(e)
        if e.get_extra("guard_denied") or self.guard.blocked(key):
            self.stop(e)
            return

        async def review(prompt):
            pid = await self.context.get_current_chat_provider_id(
                umo=e.unified_msg_origin
            )
            result = await self.context.llm_generate(
                chat_provider_id=pid, prompt=prompt, system_prompt=POLICY
            )
            return result.completion_text

        reason = await self.guard.judge(key, text, phase, review, force)
        if self.guard.blocked(key):
            self.stop(e)
            return
        if reason == "安全" and phase == "in":
            return
        if reason != "安全":
            self.stop(e)
        mid = str(getattr(e.message_obj, "message_id", ""))
        eid, msg = self.guard.record(
            key, mid if re.fullmatch("-?[0-9]{1,24}", mid) else "", phase, reason
        )
        if reason == "安全":
            e.set_extra("guard_pending", eid)
        elif msg:
            msg = f"账号:{key[0][:32]} {msg}"
            if len(self.tasks) >= 8 or not self.config.get("report_group"):
                with self.guard.db:
                    self.guard.sql(
                        "UPDATE audit SET notice='unavailable' WHERE id=?", (eid,)
                    )
                return
            task = asyncio.create_task(self.notify(key[0], eid, msg))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)

    @filter.on_llm_request(priority=-10000)
    async def before(self, event: AstrMessageEvent, req):
        if event.get_platform_name() != "aiocqhttp":
            return
        try:
            text = event.message_str or ""
            if getattr(req, "prompt", None) and req.prompt != text:
                text += "\n" + req.prompt
            replies = [m for m in event.get_messages() if isinstance(m, Reply)]
            for reply in replies:
                text += "\n引用:" + str(getattr(reply, "message_str", "") or "")
            await self.check(event, text, "in", bool(replies))
        except asyncio.CancelledError:
            self.stop(event)
            raise
        except Exception:  # noqa: BLE001 - never expose plugin or provider errors
            self.stop(event)
            logger.error("守卫输入检查异常")

    @filter.on_decorating_result(priority=-10000)
    async def outgoing(self, event: AstrMessageEvent):
        if event.get_platform_name() != "aiocqhttp":
            return
        try:
            res = event.get_result()
            if res and res.chain:
                await self.check(
                    event,
                    "".join(m.text for m in res.chain if isinstance(m, Plain)),
                    "out",
                )
        except asyncio.CancelledError:
            self.stop(event)
            raise
        except Exception:  # noqa: BLE001 - never expose plugin or provider errors
            self.stop(event)
            logger.error("守卫输出检查异常")

    @filter.after_message_sent()
    async def sent(self, event: AstrMessageEvent):
        eid = event.get_extra("guard_pending")
        if eid and not event.get_extra("guard_denied"):
            with self.guard.db:
                self.guard.sql(
                    "UPDATE audit SET state='after_hook' WHERE id=? AND bot=? AND state='pending'",
                    (eid, event.get_platform_id()),
                )
