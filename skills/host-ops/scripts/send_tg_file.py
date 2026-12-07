#!/usr/bin/env python3
"""
Send any file or crisp inline screenshot(s) from the container workspace directly to Telegram chat.
Supports automatic smart slicing + Telegram MediaGroup albums for tall full-page ATS form screenshots!
Usage:
  send_tg_file.py <file_path> [caption] [--photo]
"""
import io
import json
import mimetypes
import os
import sys
import tempfile
import urllib.error
import urllib.request
import uuid


def _resolve_tg_creds() -> tuple[str, str]:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_USER_ID", "0000000000").strip()

    if not token or token.startswith("${"):
        rel_cfg = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../../config.json"))
        for cfg_path in ["/home/nanobot/.nanobot/config.json", rel_cfg]:
            if os.path.exists(cfg_path):
                with open(cfg_path, "r", encoding="utf-8") as f:
                    raw_txt = os.path.expandvars(f.read())
                    cfg = json.loads(raw_txt)
                    cand_tok = str(cfg.get("channels", {}).get("telegram", {}).get("token", "")).strip()
                    if cand_tok and not cand_tok.startswith("${"):
                        token = cand_tok
                    allow_from = cfg.get("channels", {}).get("telegram", {}).get("allowFrom", [])
                    if allow_from and (not chat_id or chat_id.startswith("${")):
                        cand_uid = str(allow_from[0]).strip()
                        if cand_uid and not cand_uid.startswith("${"):
                            chat_id = cand_uid
                if token and not token.startswith("${"):
                    break

    if not token or token.startswith("${"):
        raise RuntimeError("TELEGRAM_BOT_TOKEN not found in environment or config.json")
    return token, chat_id or "0000000000"


def _build_inline_markup(buttons: list[list[tuple[str, str]]] | None) -> str | None:
    """Build Telegram InlineKeyboardMarkup JSON from rows of (label, callback_data) tuples."""
    if not buttons:
        return None
    kb = []
    for row in buttons:
        row_items = []
        for item in row:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                lbl, data = str(item[0])[:64], str(item[1])
                # Telegram hard limit: callback_data <= 64 UTF-8 bytes
                raw = data.encode("utf-8")[:64]
                cb = raw.decode("utf-8", "ignore")
                if lbl and cb:
                    row_items.append({"text": lbl, "callback_data": cb})
        if row_items:
            kb.append(row_items)
    if not kb:
        return None
    return json.dumps({"inline_keyboard": kb}, ensure_ascii=False)


def _mirror_outbound_tg(source: str, text: str) -> None:
    """Record proactive outbound messages into workspace memory/outbound_tg_mirror.jsonl."""
    try:
        import time as _t
        ws = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
        mirror = os.path.join(ws, "memory", "outbound_tg_mirror.jsonl")
        os.makedirs(os.path.dirname(mirror), exist_ok=True)
        entry = {
            "ts_utc": _t.strftime("%Y-%m-%d %H:%M UTC", _t.gmtime()),
            "source": source or "send_tg_file",
            "text": str(text or "")[:1200],
        }
        with open(mirror, "a", encoding="utf-8") as mf:
            mf.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass


def send_telegram_text(
    text: str,
    buttons: list[list[tuple[str, str]]] | None = None,
    parse_mode: str | None = None,
    mirror_source: str = "proactive",
) -> dict:
    """Send a proactive Telegram text message with optional inline action buttons."""
    try:
        token, chat_id = _resolve_tg_creds()
    except Exception as e:
        print(f"[Telegram Mock] Missing credentials: {e} | Text: {text}")
        return {"ok": False, "error": str(e)}
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload: dict = {
        "chat_id": chat_id,
        "text": str(text or "")[:4090],
        "disable_web_page_preview": True,
    }
    if parse_mode:
        payload["parse_mode"] = parse_mode
    markup = _build_inline_markup(buttons)
    if markup:
        payload["reply_markup"] = json.loads(markup)
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        res = json.loads(resp.read().decode("utf-8"))
    if res.get("ok") and mirror_source:
        _mirror_outbound_tg(mirror_source, text)
    return res


def edit_telegram_message(
    message_id: int,
    text: str,
    buttons: list[list[tuple[str, str]]] | None = None,
    parse_mode: str | None = None,
) -> dict:
    """Live-update an existing Telegram message in place (used for % progress bars)."""
    token, chat_id = _resolve_tg_creds()
    url = f"https://api.telegram.org/bot{token}/editMessageText"
    payload: dict = {
        "chat_id": chat_id,
        "message_id": int(message_id),
        "text": str(text or "")[:4090],
        "disable_web_page_preview": True,
    }
    if parse_mode:
        payload["parse_mode"] = parse_mode
    markup = _build_inline_markup(buttons)
    if markup:
        payload["reply_markup"] = json.loads(markup)
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read(4096).decode("utf-8", "ignore")
        if "message is not modified" in raw.lower():
            return {"ok": True, "not_modified": True}
        return {"ok": False, "error": raw or f"HTTP {exc.code}"}


def send_telegram_file(
    file_path: str,
    caption: str = "",
    as_photo: bool = False,
    buttons: list[list[tuple[str, str]]] | None = None,
) -> dict:
    token, chat_id = _resolve_tg_creds()
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")

    endpoint = "sendPhoto" if as_photo else "sendDocument"
    field_name = "photo" if as_photo else "document"
    url = f"https://api.telegram.org/bot{token}/{endpoint}"

    boundary = f"----NanobotBoundary{uuid.uuid4().hex}"
    filename = os.path.basename(file_path)
    mime_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"

    with open(file_path, "rb") as f:
        file_bytes = f.read()

    parts = [
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="chat_id"\r\n\r\n'
            f"{chat_id}\r\n"
        ).encode("utf-8")
    ]
    if caption:
        parts.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="caption"\r\n\r\n'
                f"{caption[:1024]}\r\n"
            ).encode("utf-8")
        )
    markup = _build_inline_markup(buttons)
    if markup:
        parts.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="reply_markup"\r\n\r\n'
                f"{markup}\r\n"
            ).encode("utf-8")
        )
    parts.append(
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
            f"Content-Type: {mime_type}\r\n\r\n"
        ).encode("utf-8")
        + file_bytes
        + f"\r\n--{boundary}--\r\n".encode("utf-8")
    )

    body = b"".join(parts)
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Content-Length": str(len(body)),
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def send_telegram_media_group(image_blobs: list[bytes], caption: str = "") -> dict:
    """Send 2..10 PNG slices as a single crisp inline Telegram photo album (sendMediaGroup)."""
    token, chat_id = _resolve_tg_creds()
    url = f"https://api.telegram.org/bot{token}/sendMediaGroup"
    boundary = f"----NanobotAlbum{uuid.uuid4().hex}"

    media_arr = []
    for idx in range(len(image_blobs)):
        item = {"type": "photo", "media": f"attach://slice_{idx}"}
        if idx == 0 and caption:
            item["caption"] = caption[:1024]
        media_arr.append(item)

    parts = [
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="chat_id"\r\n\r\n'
            f"{chat_id}\r\n"
        ).encode("utf-8"),
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="media"\r\n\r\n'
            f"{json.dumps(media_arr, ensure_ascii=False)}\r\n"
        ).encode("utf-8"),
    ]
    for idx, blob in enumerate(image_blobs):
        parts.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="slice_{idx}"; filename="form_part_{idx+1}.png"\r\n'
                f"Content-Type: image/png\r\n\r\n"
            ).encode("utf-8")
            + blob
            + b"\r\n"
        )
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))

    body = b"".join(parts)
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Content-Length": str(len(body)),
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=40) as resp:
        return json.loads(resp.read().decode("utf-8"))


def send_telegram_photo_smart(
    file_path: str,
    caption: str = "",
    max_slices: int = 4,
    buttons: list[list[tuple[str, str]]] | None = None,
) -> dict:
    """
    Deliver any screenshot inline into Telegram chat as crisp readable photo(s):
      - Short screenshots (<= 2100px tall): sent as a single inline photo.
      - Tall ATS application forms (e.g. 853x6306 or 1905x9364): automatically sliced into
        2..4 readable ~1750px-tall cards (skipping blank footers) and delivered as an inline
        Telegram photo album (`sendMediaGroup`) so every filled field is crystal-clear on mobile!
    """
    try:
        from PIL import Image, ImageStat

        Image.MAX_IMAGE_PIXELS = 40_000_000
        with Image.open(file_path) as im:
            if im.width * im.height > 40_000_000:
                raise ValueError(f"Image exceeds 40MP decompression safety cap ({im.width}x{im.height})")
            img = im.convert("RGB")

        if img.width > 1440:
            new_h = max(1, int(round(img.height * (1440.0 / img.width))))
            img = img.resize((1440, new_h), Image.Resampling.LANCZOS)

        if img.height <= 2100 and (img.width + img.height) <= 9500:
            with tempfile.NamedTemporaryFile(prefix="tg_single_", suffix=".png", delete=False) as tf:
                img.save(tf, format="PNG", optimize=True)
                tmp_single = tf.name
            try:
                return send_telegram_file(tmp_single, caption=caption, as_photo=True, buttons=buttons)
            finally:
                try:
                    os.unlink(tmp_single)
                except OSError:
                    pass

        slice_h = 1750
        overlap = 80
        step = slice_h - overlap
        blobs: list[bytes] = []
        y = 0
        while y < img.height and len(blobs) < max_slices:
            bottom = min(img.height, y + slice_h)
            if bottom - y < 280 and blobs:
                break
            crop = img.crop((0, y, img.width, bottom))
            if blobs and ImageStat.Stat(crop.convert("L")).stddev[0] < 1.8:
                break
            buf = io.BytesIO()
            crop.save(buf, format="PNG", optimize=True)
            blobs.append(buf.getvalue())
            if bottom >= img.height:
                break
            y += step

        if len(blobs) == 1:
            with tempfile.NamedTemporaryFile(prefix="tg_slice1_", suffix=".png", delete=False) as tf:
                tf.write(blobs[0])
                tmp_one = tf.name
            try:
                return send_telegram_file(tmp_one, caption=caption, as_photo=True, buttons=buttons)
            finally:
                try:
                    os.unlink(tmp_one)
                except OSError:
                    pass
        elif len(blobs) >= 2:
            res = send_telegram_media_group(blobs, caption=caption)
            if buttons:
                try:
                    send_telegram_text("⚡ Быстрое действие по анкете выше:", buttons=buttons, mirror_source="")
                except Exception:
                    pass
            return res
    except Exception as exc:
        msg = f"{type(exc).__name__}: {exc}".lower()
        if "decompression" in msg or "40mp" in msg or "pixel" in msg:
            raise

    try:
        return send_telegram_file(file_path, caption=caption, as_photo=True, buttons=buttons)
    except Exception:
        return send_telegram_file(file_path, caption=caption, as_photo=False, buttons=buttons)


def main():
    raw_argv = sys.argv[1:]
    if not raw_argv:
        print(
            "Usage:\n"
            "  send_tg_file.py <file_path> [caption] [--photo] [--btn \"Label|/cmd\"]...\n"
            "  send_tg_file.py --text \"Message\" [--btn \"Label|/cmd\"]..."
        )
        sys.exit(1)

    as_photo = False
    text_mode: str | None = None
    btn_specs: list[tuple[str, str]] = []
    positional: list[str] = []

    i = 0
    while i < len(raw_argv):
        tok = raw_argv[i]
        if tok == "--photo":
            as_photo = True
            i += 1
        elif tok == "--text" and i + 1 < len(raw_argv):
            text_mode = raw_argv[i + 1]
            i += 2
        elif tok == "--btn" and i + 1 < len(raw_argv):
            spec = raw_argv[i + 1]
            if "|" in spec:
                lbl, cb = spec.split("|", 1)
                btn_specs.append((lbl.strip(), cb.strip()))
            else:
                btn_specs.append((spec.strip(), spec.strip()))
            i += 2
        else:
            positional.append(tok)
            i += 1

    # Group inline buttons in neat rows of 2
    buttons = [btn_specs[j : j + 2] for j in range(0, len(btn_specs), 2)] if btn_specs else None

    try:
        if text_mode is not None:
            res = send_telegram_text(text_mode, buttons=buttons, mirror_source="jenny_cli")
            if res.get("ok"):
                mid = (res.get("result") or {}).get("message_id")
                print(f"[OK] Sent Telegram message (msg_id={mid}, buttons={len(btn_specs)})")
                return
            print(f"[ERROR] Telegram API response: {res}", file=sys.stderr)
            sys.exit(1)

        if not positional:
            print("[ERROR] Missing <file_path> or --text", file=sys.stderr)
            sys.exit(1)

        file_path = positional[0]
        caption = " ".join(positional[1:]) if len(positional) > 1 else ""
        res = (
            send_telegram_photo_smart(file_path, caption=caption, buttons=buttons)
            if as_photo
            else send_telegram_file(file_path, caption=caption, as_photo=False, buttons=buttons)
        )
        if res.get("ok"):
            print(f"[OK] Sent '{os.path.basename(file_path)}' to Telegram")
        else:
            print(f"[ERROR] Telegram API response: {res}", file=sys.stderr)
            sys.exit(1)
    except Exception as e:
        print(f"[ERROR] Failed to send: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
