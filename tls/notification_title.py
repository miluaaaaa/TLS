from pathlib import Path
"""Readable results for notification titles and independent message previews."""
import json
import re
from pathlib import PurePosixPath


GENERIC_LABELS = {"", "codex", "codex 对话", "研究", "任务", "当前任务", Path.home().name, str(Path.home())}
GENERIC_LINES = {"总结", "结论", "摘要", "完成情况", "结果", "回复", "可以", "好的", "好", "对", "是的", "有", "继续", "继续检查"}
GENERIC_COMPLETION = re.compile(
    r"^(?:(?:codex|任务|本轮|工作|操作|处理|检查)\s*)?"
    r"(?:已经|已|全部|均|都|本轮)?(?:完成|结束|回复|处理完毕|跑完|改好|生效)[。.!！\s]*$", re.I
)


def _clean_text(value: object) -> str:
    text = str(value or "")
    text = re.sub(r"TLS[_\s]*SUPERVISION[_\s]*STATE\s*:\s*\{[^\n]*\}", "", text, flags=re.I)
    text = re.sub(r"TLS[_\s]*SUPERVISION[_\s]*(?:CONTINUE|COMPLETE)", "", text, flags=re.I)
    text = re.sub(r"```[\s\S]*?```", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^\n]*?\)", r"\1", text)
    text = re.sub(r"https?://\S+|(?:/[\w.~-]+){2,}", "", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"\bsk-[A-Za-z0-9_-]{12,}\b", "", text)
    text = re.sub(r"[*`]", "", text)
    return text


def _sentences(value: object) -> list[str]:
    sentences = []
    for line in _clean_text(value).splitlines():
        line = re.sub(r"^\s*(?:[>#\-•]+\s*|\d+(?:[.)]\s+|、\s*))", "", line)
        line = re.sub(r"\s+", " ", line).strip()
        if not line or re.fullmatch(r"[-=_|\s]+", line):
            continue
        for sentence in re.split(r"[。！？!?；;]+|\.(?=\s|$)", line):
            sentence = sentence.strip(" ：:。.!！")
            if sentence and sentence.casefold() not in GENERIC_LINES:
                sentences.append(sentence)
    return sentences


def _conversation_label(conversation: object) -> str:
    label = str(conversation or "").strip()
    if label.casefold() in GENERIC_LABELS:
        return ""
    if label.startswith("/"):
        label = PurePosixPath(label).name
    return " ".join(_clean_text(label).split())


def _supervision_status(answer: object) -> str:
    match = re.search(r"TLS_SUPERVISION_STATE\s*:\s*(\{[^\n]*\})", str(answer or ""))
    if not match:
        return ""
    try:
        state = json.loads(match.group(1))
    except ValueError:
        return ""
    if not isinstance(state, dict):
        return ""
    if state.get("status") == "fault":
        return "监督故障"
    if state.get("status") == "blocked":
        return "监督受阻"
    if state.get("fault") not in (None, "", "none"):
        return "监督故障"
    return ""


def _result_sentences(answer: object, user_message: object) -> list[str]:
    sentences = _sentences(answer)
    substantive = [sentence for sentence in sentences if not GENERIC_COMPLETION.fullmatch(sentence)]
    if substantive:
        return substantive
    request = next((sentence for sentence in _sentences(user_message)
                    if sentence not in {"继续", "继续检查"}), "")
    if request:
        return [f"{request} · {sentences[0] if sentences else '收到新回复'}"]
    return sentences or ["任务更新"]


def _with_context(text: str, answer: object, conversation: object) -> str:
    status = _supervision_status(answer)
    if status:
        text = f"{status}：{text}"
    label = _conversation_label(conversation)
    if label and label.casefold() not in text.casefold():
        text = f"{text} · {label}"
    return text


def notification_title(answer: object, user_message: object = "", conversation: object = "") -> str:
    """Keep a complete result sentence; the client controls its visible width."""
    sentences = _result_sentences(answer, user_message)
    result = sentences[0]
    if len(sentences) > 1 and re.match(r"但|不过|然而|尚未|未通过|未验收|待验收|仍需|仍未", sentences[1]):
        result = "。".join(sentences[:2])
    return _with_context(result, answer, conversation)


def notification_summary(answer: object, user_message: object = "", conversation: object = "") -> str:
    """Front-load the result and retain the next sentence for message previews."""
    result = "。".join(_result_sentences(answer, user_message)[:2])
    return _with_context(result, answer, conversation)
