"""Draws the pictures of the README, dark and light, from the mark, the fonts of
the approval window, and what the program printed.

    pip install playwright pillow
    cargo run --example window-states -- target/window-states
    python docs/assets/render.py target/window-states
"""

import html
import io
import re
import sys
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent
ASSETS = HERE.parent.parent / "assets"
KEY = "#F23F2B"
MARK = re.search(r' d="([^"]+)"', (ASSETS / "mark.svg").read_text(encoding="utf-8"))[1]
WORDMARK = re.sub(r'width="[\d.]+" height="[\d.]+"', 'height="44" style="display:block"',
                  (ASSETS / "wordmark.svg").read_text(encoding="utf-8"), count=1)

THEMES = {
    "dark": {"field": "#1B2028", "ink": "#FFFFFF", "quiet": "#99A1AE", "line": "#2E3540",
             "key": "#FF6A57", "careful": "#E6A53C", "good": "#5CB87A"},
    "light": {"field": "#ECEEF2", "ink": "#0D1117", "quiet": "#566070", "line": "#D3D8DF",
              "key": "#C42A18", "careful": "#8A5300", "good": "#1B7A3D"},
}

STYLE = f"""
@font-face {{ font-family: Text; src: url({(ASSETS / 'fonts/Geist.ttf').as_uri()}); font-weight: 100 900 }}
@font-face {{ font-family: Code; src: url({(ASSETS / 'fonts/GeistMono.ttf').as_uri()}); font-weight: 100 900 }}
* {{ box-sizing: border-box; margin: 0 }}
html, body {{ background: transparent }}
body {{ width: 1280px; font-family: Text; -webkit-font-smoothing: antialiased }}
#picture {{ position: relative; width: 1280px; border-radius: 16px; overflow: hidden }}
#picture > * {{ position: absolute }}
"""


def crossing(theme, height, margin, text, right):
    """The key crosses the wall: its teeth on the agent's side, its head at the
    site. Its top meets the top of the name, its lowest tooth the last line."""
    c = THEMES[theme]
    return f"""
<div id=picture style="height:{height}px;background:{c['field']};color:{c['ink']}">
  <div id=wall style="top:0;right:0;bottom:0;background:{KEY}"></div>
  <div id=name style="left:64px;top:{margin}px">{WORDMARK}</div>
  <div id=text style="left:60px;bottom:{margin - 14}px;font-size:{text}px;line-height:.98;font-weight:700;letter-spacing:-.045em">
    Your agent<br>uses the key.<br>It never sees it.</div>
  <svg style="left:0;top:0" width="1280" height="{height}">
    <clipPath id=agent><rect width="1280" height="{height}"/></clipPath>
    <clipPath id=site><rect width="1280" height="{height}"/></clipPath>
    <g clip-path="url(#agent)"><path class=key fill="{KEY}" fill-rule="evenodd" d="{MARK}"/></g>
    <g clip-path="url(#site)"><path class=key fill="#FFFFFF" fill-rule="evenodd" d="{MARK}"/></g>
  </svg>
</div>
<script>
  const name = document.querySelector('#name path').getBoundingClientRect();
  const text = document.querySelector('#text');
  const pen = document.createElement('canvas').getContext('2d');
  pen.font = '700 {text}px Text';
  const line = text.getBoundingClientRect().bottom - {text} * .98;
  const face = pen.measureText('I');
  const rise = ({text} * .98 - (face.fontBoundingBoxAscent + face.fontBoundingBoxDescent)) / 2;
  const base = line + rise + face.fontBoundingBoxAscent;
  const box = document.querySelector('.key').getBBox(), size = (base - name.top) / box.height;
  const left = {right} - (box.x + box.width) * size;
  for (const key of document.querySelectorAll('.key'))
    key.setAttribute('transform', `translate(${{left}} ${{name.top - box.y * size}}) scale(${{size}})`);
  // The teeth end at 25 on the 64 grid of the mark.
  const wall = Math.round(left + 27 * size);
  document.querySelector('#wall').style.left = wall + 'px';
  document.querySelector('#agent rect').setAttribute('width', wall);
  document.querySelector('#site rect').setAttribute('x', wall);
</script>"""


def terminal(theme, lines, command):
    """What the program printed, with its own colors."""
    c = THEMES[theme]
    role = {"38;2;242;63;43": "key", "38;2;132;138;150": "quiet",
            "38;2;230;165;60": "careful", "38;2;92;184;122": "good"}

    def paint(match):
        code, text = match.groups()
        style = "font-weight:650" if code == "1" else f"color:{c[role[code]]}"
        return f'<span style="{style}">{text}</span>'

    body = html.escape(lines, quote=False)
    while "\x1b[" in body:
        body = re.sub("\x1b\\[([0-9;]+)m([^\x1b]*)\x1b\\[0m", paint, body)
    # The folder is the one that the recording shows, and what was typed stands out.
    quiet = f"<span style=\"color:{c['quiet']}\">"
    prompt = re.compile(r"^PS \S+&gt;", re.M)
    folder = prompt.search(body)
    folder = folder[0] if folder else r"PS ~\code&gt;"
    body = prompt.sub(lambda match: f"{quiet}{match[0]}</span>", body)
    rows = lines.count("\n") + 2
    return f"""
<div id=picture style="height:{rows * 34 + 80}px;background:{c['field']};color:{c['ink']}">
  <pre style="left:48px;top:40px;font:450 22px/34px Code">{quiet}{folder}</span> {command}
{body}</pre></div>"""


def window(theme, states):
    """The approval window as the program draws it, with its round corners."""
    picture = (states / f"question-{theme}-200.png").resolve().as_uri()
    return f"""
<div id=picture style="width:580px;height:365px;border-radius:10px">
  <img src="{picture}" width=580 height=365></div>"""


POINTER = """<svg style="left:{}px;top:{}px" width="14" height="21" viewBox="-1 -1 14 21">
  <path d="M0 0V16.5L3.9 12.9L6.7 19.3L9.2 18.2L6.5 11.9H11.8Z" fill="#FFF" stroke="#000"/></svg>"""


def moving(page, theme, states):
    """Someone holds Once for as long as the program asks them to."""
    start, end = (470, 338), (350, 301)
    steps = [(f"question-{theme}-200.png", start, 1600)]
    for step in range(1, 13):
        part = 1 - (1 - step / 12) ** 3
        at = [a + (b - a) * part for a, b in zip(start, end)]
        over = "moving-{}-00.png" if at[0] < 374 and at[1] < 320 else "question-{}-200.png"
        steps.append((over.format(theme), at, 40))
    steps.append((f"moving-{theme}-00.png", end, 300))
    steps += [(f"moving-{theme}-{step:02}.png", end, 41) for step in range(1, 17)]
    steps.append((f"allowed-{theme}-200.png", end, 2800))

    frames = []
    for name, at, _ in steps:
        picture = (states / name).resolve().as_uri()
        frames.append(Image.open(io.BytesIO(shoot(page, f"""
<div id=picture style="width:580px;height:365px;border-radius:10px">
  <img src="{picture}" width=580 height=365>{POINTER.format(*at)}</div>"""))))
    frames[0].save(HERE / f"moving-{theme}.png", save_all=True, append_images=frames[1:],
                   duration=[time for *_, time in steps], loop=0, optimize=True)


def draw(states):
    pictures = {"hero": lambda t: crossing(t, 440, 48, 84, 1216),
                "window": lambda t: window(t, states)}
    for record in sorted((HERE / "printed").glob("*.txt")):
        command, _, lines = record.read_text(encoding="utf-8").partition("\n")
        pictures[record.stem] = lambda t, l=lines.rstrip("\n"), c=command: terminal(t, l, c)
    with sync_playwright() as play:
        browser = play.chromium.launch(channel="msedge")
        page = browser.new_page(viewport={"width": 1280, "height": 800}, device_scale_factor=2)
        for name, picture in pictures.items():
            for theme in THEMES:
                (HERE / f"{name}-{theme}.png").write_bytes(shoot(page, picture(theme)))
        for theme in THEMES:
            moving(page, theme, states)
        # GitHub shows this one where the link is shared. It has square corners.
        social = shoot(page, crossing("dark", 640, 72, 82, 1216), square=True)
        (HERE / "social.png").write_bytes(social)
        browser.close()


def shoot(page, body, square=False):
    source = HERE / "picture.html"
    corners = "#picture { border-radius: 0 }" if square else ""
    source.write_text(f"<!doctype html><meta charset=utf-8><style>{STYLE}{corners}</style>"
                      f"<script>document.fonts.load('700 20px Text')</script><body>{body}", encoding="utf-8")
    page.goto(source.as_uri())
    # The fonts change every measure, so the picture is laid out again with them in place.
    page.evaluate("""async () => {
        await Promise.all(['Text', 'Code'].map(f => document.fonts.load('700 20px ' + f)));
        const script = document.querySelector('body script');
        if (script) (0, eval)('{' + script.textContent + '}');
    }""")
    assert page.evaluate("[...document.fonts].every(f => f.status === 'loaded')"), "a font is missing"
    box = page.evaluate("""() => { const p = document.querySelector('#picture');
        return [p.scrollWidth - p.clientWidth, p.scrollHeight - p.clientHeight] }""")
    assert max(box) <= 1, f"{body[:80]} does not fit: {box}"
    source.unlink()
    return page.locator("#picture").screenshot(omit_background=True)


if __name__ == "__main__":
    draw(Path(sys.argv[1]))
