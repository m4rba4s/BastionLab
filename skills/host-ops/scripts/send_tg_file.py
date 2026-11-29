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


def send_telegram_file(file_path: str, caption: str = "", as_photo: bool = False) -> dict:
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


def send_telegram_photo_smart(file_path: str, caption: str = "", max_slices: int = 4) -> dict:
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
                return send_telegram_file(tmp_single, caption=caption, as_photo=True)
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
            # Avoid tiny trailing sliver < 280px by merging or skipping if mostly blank
            if bottom - y < 280 and blobs:
                break
            crop = img.crop((0, y, img.width, bottom))
            # Skip pure blank/solid-color footer slices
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
                return send_telegram_file(tmp_one, caption=caption, as_photo=True)
            finally:
                try:
                    os.unlink(tmp_one)
                except OSError:
                    pass
        elif len(blobs) >= 2:
            return send_telegram_media_group(blobs, caption=caption)
    except Exception as exc:
        msg = f"{type(exc).__name__}: {exc}".lower()
        if "decompression" in msg or "40mp" in msg or "pixel" in msg:
            raise

    try:
        return send_telegram_file(file_path, caption=caption, as_photo=True)
    except Exception:
        return send_telegram_file(file_path, caption=caption, as_photo=False)


def main():
    args = [a for a in sys.argv[1:] if a != "--photo"]
    as_photo = "--photo" in sys.argv[1:]

    if not args:
        print("Usage: send_tg_file.py <file_path> [caption] [--photo]")
        sys.exit(1)

    file_path = args[0]
    caption = " ".join(args[1:]) if len(args) > 1 else ""

    try:
        res = (
            send_telegram_photo_smart(file_path, caption=caption)
            if as_photo
            else send_telegram_file(file_path, caption=caption, as_photo=False)
        )
        if res.get("ok"):
            print(f"[OK] Sent '{os.path.basename(file_path)}' to Telegram")
        else:
            print(f"[ERROR] Telegram API response: {res}", file=sys.stderr)
            sys.exit(1)
    except Exception as e:
        print(f"[ERROR] Failed to send file: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
