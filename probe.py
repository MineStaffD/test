"""
probe.py — автономная диагностика прохода Cloudflare на bandit.camp.

В отличие от сниффера этот файл ничего не сниффит: он по очереди перебирает
варианты окружения браузера, пытается пройти челлендж и складывает результат
каждой попытки в /log и в /tmp/probe_results.jsonl.

Запуск: python probe.py  (Render подхватит $PORT сам)
Эндпоинты:
  GET /      — статус прогона
  GET /log   — полный JSON со всеми результатами
  GET /health
"""

import os
import gc
import json
import subprocess
import sys
import time
import shutil
import asyncio
import logging
import threading
import traceback
import tempfile
from datetime import datetime, timezone
from flask import Flask, jsonify, Response

# ==================== НАСТРОЙКИ ====================
PORT = int(os.getenv("PORT", 8080))
TARGET = os.getenv("PROBE_TARGET", "https://bandit.camp")
MAX_WAIT = int(os.getenv("PROBE_WAIT", "120"))      # челлендж решается 50-75с, 120с — рабочий потолок
PAUSE_BETWEEN = int(os.getenv("PROBE_PAUSE", "5"))  # пауза между вариантами
RESULT_FILE = os.getenv("PROBE_RESULT_FILE", "/tmp/probe_results.jsonl")
SHOTS_DIR = os.getenv("PROBE_SHOTS_DIR", "/tmp/probe_shots")
RUN_ONCE = os.getenv("PROBE_RUN_ONCE", "1") == "1"  # повторить круг ещё раз?

CF_MARKERS = (
    "just a moment",
    "attention required",
    "checking your browser",
    "один момент",
    "подождите",
    "проверка безопасности",
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("PROBE")
logging.getLogger("werkzeug").setLevel(logging.ERROR)

app = Flask(__name__)
RESULTS = []
STATE = {"done": False, "current": None, "started": None, "variant_index": 0}
LOCK = threading.Lock()


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def save_result(result):
    with LOCK:
        RESULTS.append(result)
    try:
        with open(RESULT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(result, ensure_ascii=False) + "\n")
    except Exception as e:
        log.error(f"Не удалось записать результат: {e}")


# ==================== FLASK ====================
@app.route("/", methods=["GET"])
def index():
    with LOCK:
        return jsonify({
            "status": "probe",
            "target": TARGET,
            "max_wait": MAX_WAIT,
            "run_once": RUN_ONCE,
            "started": STATE["started"],
            "current": STATE["current"],
            "variant_index": STATE["variant_index"],
            "variants_total": len(VARIANTS),
            "attempts": len(RESULTS),
        }), 200


@app.route("/log", methods=["GET"])
def get_log():
    with LOCK:
        return jsonify({
            "done": STATE["done"],
            "current": STATE["current"],
            "total_variants": len(VARIANTS),
            "attempts": len(RESULTS),
            "results": list(RESULTS),
        }), 200


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200


@app.route("/shot/<variant>", methods=["GET"])
def get_shot(variant):
    """Скриншот варианта глазами: отличить заглушку от реального челленджа."""
    safe = os.path.basename(variant)
    path = _atomic_shot_path(safe)
    if not os.path.isfile(path):
        return jsonify({"error": "нет скриншота", "variant": safe}), 404
    with open(path, "rb") as f:
        data = f.read()
    return Response(data, mimetype="image/png",
                    headers={"Cache-Control": "no-cache"})


@app.route("/html/<variant>", methods=["GET"])
def get_html(variant):
    """Сырой HTML варианта — видно, что именно отдал Cloudflare."""
    safe = os.path.basename(variant)
    path = os.path.join(SHOTS_DIR, f"{safe}.html")
    if not os.path.isfile(path):
        return jsonify({"error": "нет html", "variant": safe}), 404
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()
    return Response(content, mimetype="text/html",
                    headers={"Cache-Control": "no-cache"})


@app.route("/shots", methods=["GET"])
def list_shots():
    try:
        files = sorted(os.listdir(SHOTS_DIR))
    except Exception:
        files = []
    return jsonify({"dir": SHOTS_DIR, "files": files}), 200


def run_flask():
    app.run(host="0.0.0.0", port=PORT, debug=False, use_reloader=False)


# ==================== ПРОВЕРКИ СТРАНИЦЫ ====================
def _atomic_shot_path(variant):
    return os.path.join(SHOTS_DIR, f"{variant}.png")


def _atomic_html_path(variant):
    return os.path.join(SHOTS_DIR, f"{variant}.html")


async def save_artifacts(page, variant):
    """Скриншот и HTML страницы — чтобы видеть глазами, что отдаёт Cloudflare."""
    paths = {}
    try:
        os.makedirs(SHOTS_DIR, exist_ok=True)
    except Exception:
        return paths

    try:
        png = _atomic_shot_path(variant)
        await asyncio.wait_for(page.screenshot(path=png, full_page=False), timeout=15)
        paths["screenshot"] = png
    except Exception as e:
        paths["screenshot_error"] = str(e)

    try:
        html = await asyncio.wait_for(page.content(), timeout=10)
        hp = _atomic_html_path(variant)
        with open(hp, "w", encoding="utf-8", errors="ignore") as f:
            f.write(html)
        paths["html"] = hp
        paths["html_len"] = len(html)
        low = html.lower()
        paths["markers"] = {
            "challenge_platform": "challenge-platform" in low,
            "turnstile": "turnstile" in low,
            "cf_chl_opt": "cf-chl-opt" in low,
            "camo": "camo" in low,
            "blocked_text": "you have been blocked" in low or "доступ ограничен" in low,
        }
    except Exception as e:
        paths["html_error"] = str(e)
    return paths


async def page_probe(page):
    """Собирает отпечаток и состояние страницы, не падая при любой ошибке."""
    data = {
        "url": None, "title": None, "ua": None, "platform": None, "webdriver": None,
        "languages": None, "plugins": None, "hardware_concurrency": None,
        "device_memory": None, "challenge_iframes": [], "challenge_stage": False,
        "heading": None, "body_len": 0, "body_head": None,
    }
    try:
        data["url"] = page.url
    except Exception:
        pass
    try:
        data["title"] = await asyncio.wait_for(page.title(), timeout=4)
    except Exception:
        pass
    try:
        data.update(await asyncio.wait_for(page.evaluate("""() => ({
            ua: navigator.userAgent,
            platform: navigator.platform,
            webdriver: navigator.webdriver,
            languages: navigator.languages,
            plugins: navigator.plugins ? navigator.plugins.length : -1,
            hardware_concurrency: navigator.hardwareConcurrency,
            device_memory: navigator.deviceMemory || null,
        })"""), timeout=5))
    except Exception:
        pass
    try:
        frames = page.locator("iframe")
        n = await asyncio.wait_for(frames.count(), timeout=3)
        for i in range(min(n, 10)):
            try:
                src = await asyncio.wait_for(frames.nth(i).get_attribute("src"), timeout=1)
            except Exception:
                src = None
            if not src:
                continue
            if any(k in src.lower() for k in ("challenge", "turnstile", "cloudflare", "cdn-cgi")):
                try:
                    box = await asyncio.wait_for(frames.nth(i).bounding_box(), timeout=1)
                except Exception:
                    box = None
                data["challenge_iframes"].append({
                    "src": src[:100],
                    "size": f"{int(box['width'])}x{int(box['height'])}" if box else "hidden",
                })
    except Exception:
        pass
    try:
        data["challenge_stage"] = await asyncio.wait_for(
            page.locator("#challenge-stage").count(), timeout=2) > 0
    except Exception:
        pass
    try:
        data["body_len"] = await asyncio.wait_for(
            page.evaluate("() => document.body ? document.body.innerText.length : 0"), timeout=4)
    except Exception:
        pass
    return data


def is_challenge(probe):
    title = (probe.get("title") or "").lower()
    return any(marker in title for marker in CF_MARKERS)


async def try_click_challenge(page):
    """Пытается прожать виджет, если он вообще появился."""
    clicked = []
    try:
        for frame in page.frames:
            furl = (frame.url or "").lower()
            if not any(k in furl for k in ("challenges.cloudflare.com", "challenge-platform", "cdn-cgi")):
                continue
            for sel in ('input[type="checkbox"]', "label.ctp-checkbox-label", 'div[role="checkbox"]'):
                try:
                    loc = frame.locator(sel)
                    if await asyncio.wait_for(loc.count(), timeout=1.5) == 0:
                        continue
                    target = loc.first
                    if not await asyncio.wait_for(target.is_visible(), timeout=1.5):
                        continue
                    await asyncio.wait_for(target.click(timeout=1500), timeout=4)
                    clicked.append(sel)
                except Exception:
                    continue
    except Exception:
        pass
    return clicked


async def cookies_of(page):
    try:
        cookies = await asyncio.wait_for(page.context.cookies(), timeout=4)
        return sorted({c["name"] for c in cookies})
    except Exception:
        return []


# ==================== ВАРИАНТЫ ====================
BASE_ARGS = [
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--use-gl=swiftshader",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-sync",
    "--mute-audio",
    "--window-size=1280,720",
    "--disable-features=Translate,MediaRouter,OptimizationHints",
]

STEALTH_OFF_ARGS = []
STEALTH_ON_ARGS = ["--disable-blink-features=AutomationControlled"]
JS_BIG = ["--js-flags=--max-old-space-size=256"]

CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
)

VARIANTS = [
    {
        "name": "01_chromium_new_plain",
        "engine": "chromium",
        "headless": "new",
        "stealth": False,
        "args": STEALTH_OFF_ARGS + JS_BIG,
    },
    {
        "name": "02_chromium_new_stealth",
        "engine": "chromium",
        "headless": "new",
        "stealth": True,
        "args": STEALTH_ON_ARGS + JS_BIG,
    },
    {
        "name": "03_chromium_classic_stealth",
        "engine": "chromium",
        "headless": "classic",
        "stealth": True,
        "args": STEALTH_ON_ARGS + JS_BIG,
    },
    {
        "name": "04_chromium_new_stealth_ru",
        "engine": "chromium",
        "headless": "new",
        "stealth": True,
        "args": STEALTH_ON_ARGS + JS_BIG,
        "locale": "ru-RU",
        "timezone": "Europe/Moscow",
    },
    {
        "name": "05_chromium_new_stealth_ua",
        "engine": "chromium",
        "headless": "new",
        "stealth": True,
        "args": STEALTH_ON_ARGS + JS_BIG,
        "user_agent": CHROME_UA,
    },
    {
        "name": "06_chromium_new_stealth_small_viewport",
        "engine": "chromium",
        "headless": "new",
        "stealth": True,
        "args": STEALTH_ON_ARGS + JS_BIG,
        "viewport": {"width": 1366, "height": 768},
    },
    {
        "name": "07_firefox_stealth",
        "engine": "firefox",
        "headless": "classic",
        "stealth": True,
        "args": [],
    },
    {
        "name": "08_webkit_stealth",
        "engine": "webkit",
        "headless": "classic",
        "stealth": True,
        "args": [],
    },
    # --- Варианты на базе прошедших (02, 03, 05, 07) для подтверждения стабильности ---
    {
        "name": "09_firefox_stealth_ua",
        "engine": "firefox",
        "headless": "classic",
        "stealth": True,
        "args": [],
        "user_agent": CHROME_UA,
    },
    {
        "name": "10_firefox_stealth_ru",
        "engine": "firefox",
        "headless": "classic",
        "stealth": True,
        "args": [],
        "locale": "ru-RU",
        "timezone": "Europe/Moscow",
    },
    {
        "name": "11_chromium_classic_stealth_ua",
        "engine": "chromium",
        "headless": "classic",
        "stealth": True,
        "args": STEALTH_ON_ARGS + JS_BIG,
        "user_agent": CHROME_UA,
    },
    {
        "name": "12_chromium_new_stealth_repeat",
        "engine": "chromium",
        "headless": "new",
        "stealth": True,
        "args": STEALTH_ON_ARGS + JS_BIG,
    },
]


async def run_variant(p, variant):
    """Запускает один вариант и возвращает подробный результат."""
    name = variant["name"]
    result = {
        "variant": name,
        "engine": variant["engine"],
        "headless": variant["headless"],
        "stealth": variant.get("stealth", False),
        "started": now_iso(),
        "mac": now_iso(),
        "ok": False,
        "passed": False,
        "passed_after_sec": None,
        "title_first": None,
        "title_last": None,
        "clicked": [],
        "cookies": [],
        "probe": {},
        "timeline": [],
        "artifacts": {},
        "http_status": None,
        "cf_ray": None,
        "cf_mitigated": None,
        "server": None,
        "error": None,
    }

    user_data_dir = tempfile.mkdtemp(prefix=f"probe_{name}_")
    browser = None
    context = None

    try:
        engine = getattr(p, variant["engine"])

        if variant["engine"] == "chromium":
            launch_args = dict(args=BASE_ARGS + variant.get("args", []))
            if variant["headless"] == "new":
                launch_args["headless"] = False
                launch_args["args"] = launch_args["args"] + ["--headless=new"]
            else:
                launch_args["headless"] = True
        else:
            # Firefox/WebKit не понимают chromium-флаги: с ними браузер просто не стартует
            launch_args = dict(headless=True, args=[])

        ctx_kwargs = {
            "user_data_dir": user_data_dir,
            "viewport": variant.get("viewport", {"width": 1280, "height": 720}),
            "java_script_enabled": True,
            "ignore_https_errors": False,
        }
        if variant.get("locale"):
            ctx_kwargs["locale"] = variant["locale"]
        if variant.get("timezone"):
            ctx_kwargs["timezone_id"] = variant["timezone"]
        if variant.get("user_agent"):
            ctx_kwargs["user_agent"] = variant["user_agent"]

        log.info(f"▶ [{name}] запуск браузера ({variant['engine']}, {variant['headless']})")
        context = await engine.launch_persistent_context(**ctx_kwargs, **launch_args)
        page = context.pages[0] if context.pages else await context.new_page()

        if variant.get("stealth"):
            try:
                import stealth as stealth_mod
                applied = await stealth_mod.apply_stealth(page)
                result["stealth_applied"] = bool(applied)
                log.info(f"▶ [{name}] stealth применён: {applied} (файл {stealth_mod.__file__})")
            except Exception as e:
                result["stealth_applied"] = False
                result["stealth_error"] = f"{type(e).__name__}: {e}"
                log.error(f"⛔ [{name}] STEALTH НЕ ПРИМЕНЁН: {e} — результат варианта недействителен "
                          f"(проверь, что stealth.py лежит рядом с probe.py)")

        log.info(f"▶ [{name}] переход на {TARGET}")
        try:
            response = await page.goto(TARGET, wait_until="domcontentloaded", timeout=45000)
            if response is not None:
                try:
                    headers = response.headers
                except Exception:
                    headers = {}
                result["http_status"] = getattr(response, "status", None)
                result["cf_ray"] = headers.get("cf-ray")
                result["cf_mitigated"] = headers.get("cf-mitigated")
                result["server"] = headers.get("server")
                log.info(f"▶ [{name}] HTTP {result['http_status']} server={result['server']!r} "
                         f"cf-ray={result['cf_ray']} mitigated={result['cf_mitigated']}")
        except Exception as e:
            raise RuntimeError(f"Не удалось открыть страницу: {e}")

        t0 = time.time()
        title_first = None
        last_title = None
        click_count = 0

        while True:
            elapsed = time.time() - t0
            if elapsed > MAX_WAIT:
                break

            probe = await page_probe(page)
            title = probe.get("title") or ""

            if title_first is None:
                title_first = title
            if title != last_title:
                result["timeline"].append({"t": round(elapsed, 1), "title": title,
                                           "iframes": len(probe.get("challenge_iframes") or [])})
                log.info(f"▶ [{name}] t={elapsed:.0f}s title={title[:60]!r} "
                         f"iframes={len(probe.get('challenge_iframes') or [])}")
                last_title = title

            if not is_challenge(probe):
                result["passed"] = True
                result["passed_after_sec"] = round(elapsed, 1)
                result["probe"] = probe
                result["cookies"] = await cookies_of(page)
                log.info(f"✅ [{name}] ПРОЙДЕНО за {elapsed:.1f}с. title={title[:60]!r}")
                break

            if probe.get("challenge_iframes") and click_count < 6:
                clicked = await try_click_challenge(page)
                if clicked:
                    click_count += 1
                    result["clicked"].append({"t": round(elapsed, 1), "selectors": clicked})
                    log.info(f"▶ [{name}] клик по виджету: {clicked}")

            await asyncio.sleep(2)

        final = await page_probe(page)
        result["probe"] = final
        result["title_first"] = title_first
        result["title_last"] = final.get("title")
        result["cookies"] = await cookies_of(page)
        result["artifacts"] = await save_artifacts(page, name)
        result["ok"] = True

        if not result["passed"]:
            art = result.get("artifacts") or {}
            markers = art.get("markers") or {}
            log.info(f"❌ [{name}] не пройдено за {MAX_WAIT}с. "
                     f"title={result['title_last']!r} iframes={len(final.get('challenge_iframes') or [])} "
                     f"body_len={final.get('body_len')} markers={markers}")
            log.info(f"🖼 [{name}] скриншот: /shot/{name} | html: /html/{name}")

    except Exception as e:
        result["error"] = f"{type(e).__name__}: {e}"
        log.error(f"💥 [{name}] ошибка: {result['error']}")
        log.debug(traceback.format_exc())
    finally:
        for closer in (context, browser):
            if closer is not None:
                try:
                    await asyncio.wait_for(closer.close(), timeout=20)
                except Exception:
                    pass
        shutil.rmtree(user_data_dir, ignore_errors=True)
        gc.collect()
        result["finished"] = now_iso()

    return result


# ==================== БРАУЗЕРЫ PLAYWRIGHT ====================
BROWSERS = ("chromium", "firefox", "webkit")


def _cache_dirs():
    """Возможные пути к кэшу браузеров Playwright."""
    dirs = []
    env = os.getenv("PLAYWRIGHT_BROWSERS_PATH")
    if env:
        dirs.append(env)
    dirs.append(os.path.expanduser("~/.cache/ms-playwright"))
    dirs.append("/opt/render/.cache/ms-playwright")
    dirs.append("/root/.cache/ms-playwright")
    return dirs


def _browser_present(name):
    """Есть ли уже установленный движок в кэше."""
    for base in _cache_dirs():
        if not os.path.isdir(base):
            continue
        for entry in os.listdir(base):
            if not entry.lower().startswith(name):
                continue
            path = os.path.join(base, entry)
            try:
                if any(os.scandir(path)):
                    return True
            except Exception:
                continue
    return False


def ensure_browsers():
    """Проверяет браузеры и ставит недостающие.

    Билд обычно ставит их сам, но Render переиспользует кэш, поэтому
    проверяем на старте — иначе все варианты падают с 'Executable doesn't exist'.
    """
    missing = [b for b in BROWSERS if not _browser_present(b)]
    if not missing:
        log.info(f"✅ Браузеры Playwright на месте: {', '.join(BROWSERS)}")
        return True

    log.warning(f"⚠️ Не найдены браузеры: {', '.join(missing)}. Ставлю при старте...")
    ok = True
    for name in missing:
        cmd = [sys.executable, "-m", "playwright", "install", name]
        log.info(f"⬇️ {' '.join(cmd)}")
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
            if proc.returncode != 0:
                ok = False
                tail = ((proc.stderr or "") + (proc.stdout or ""))[-600:]
                log.error(f"❌ {name} не установлен (код {proc.returncode}): {tail}")
            else:
                log.info(f"✅ {name} установлен.")
        except Exception as e:
            ok = False
            log.error(f"❌ Ошибка установки {name}: {e}")

    if not ok:
        log.critical(
            "Браузеры не встали. Build Command должен быть: "
            "pip install -r requirements.txt && playwright install --with-deps chromium firefox webkit"
        )
    return ok


# ==================== ПРОГОН ====================
async def run_all():
    from playwright.async_api import async_playwright

    STATE["started"] = now_iso()
    log.info(f"=== PROBE START: вариантов {len(VARIANTS)}, ожидание до {MAX_WAIT}с на вариант ===")

    if not ensure_browsers():
        log.critical("Прогон отменён: браузеры недоступны.")

    async with async_playwright() as p:
        round_no = 0
        while True:
            round_no += 1
            log.info(f"=== Круг {round_no} ===")

            for index, variant in enumerate(VARIANTS, start=1):
                STATE["current"] = variant["name"]
                STATE["variant_index"] = index
                log.info(f"--- [{index}/{len(VARIANTS)}] {variant['name']} ---")

                result = await run_variant(p, variant)
                save_result(result)

                try:
                    passed = [r["variant"] for r in RESULTS if r.get("passed")]
                    log.info(f"--- Итог после {variant['name']}: пройдено {len(passed)}"
                             f" ({', '.join(passed) if passed else 'нет'}) ---")
                except Exception:
                    pass

                await asyncio.sleep(PAUSE_BETWEEN)

            if RUN_ONCE:
                break
            log.info("=== Круг завершён, повтор через 60с ===")
            await asyncio.sleep(60)

    STATE["done"] = True
    STATE["current"] = None
    passed = [r["variant"] for r in RESULTS if r.get("passed")]
    log.info(f"=== PROBE DONE: пройдено {len(passed)}/{len(RESULTS)}: {passed} ===")


def restartable_worker():
    """Обёртка: если весь прогон упал, не теряем процесс — просто ждём и пробуем снова."""
    while True:
        try:
            asyncio.run(run_all())
            return
        except Exception as e:
            log.critical(f"Ошибка прогона: {e}")
            log.debug(traceback.format_exc())
            time.sleep(15)


if __name__ == "__main__":
    flask_thread = threading.Thread(target=run_flask, daemon=True)
    flask_thread.start()
    log.info(f"Probe API на :{PORT} — результаты в {RESULT_FILE}")
    restartable_worker()
