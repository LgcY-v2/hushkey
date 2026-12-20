use super::{model::*, paint::*};
use windows::core::Result;

const PAD: f32 = 24.;
pub const WIDTH: f32 = 580.;
const EDGE: u32 = 0xf23f2b;

#[derive(Clone, Copy)]
struct Theme {
    paper: u32,
    base: u32,
    line: u32,
    ink: u32,
    body: u32,
    quiet: u32,
    track: u32,
    cap: u32,
    foot: u32,
    rim: u32,
    key: u32,
    warm: u32,
    warning: u32,
}
const DARK: Theme = Theme {
    paper: 0x191a1f,
    base: 0x111216,
    line: 0x313237,
    ink: 0xf7f7f9,
    body: 0xc2c3cb,
    quiet: 0x999ca9,
    track: 0x656773,
    cap: 0x2a2b32,
    foot: 0x212228,
    rim: 0x3c3e45,
    key: 0x321f1e,
    warm: 0xff997f,
    warning: 0xf6bf6e,
};
const LIGHT: Theme = Theme {
    paper: 0xffffff,
    base: 0xf8f8fa,
    line: 0xdfdfe4,
    ink: 0x151519,
    body: 0x454651,
    quiet: 0x626371,
    track: 0x9495a0,
    cap: 0xffffff,
    foot: 0xf3f3f6,
    rim: 0xd5d5dc,
    key: 0xffede8,
    warm: 0xaf2819,
    warning: 0x874400,
};

pub fn render<'g>(
    g: &'g Graphics,
    sheet: &Sheet,
    f: &Frame,
    light: bool,
    dpi: u32,
) -> Result<Surface<'g>> {
    let t = if light { LIGHT } else { DARK };
    let mut probe = g.surface(1., 1., dpi)?;
    let width = if let Sheet::Ask(q) = sheet
        && q.standing != Standing::HandedOver
    {
        WIDTH.max(
            probe
                .text(&[(&q.host, 600, t.ink, true)], 12., 8192., RIGHT)?
                .w
                + 2. * PAD
                + 2.,
        )
    } else {
        WIDTH
    };
    let height = paint(&mut probe, sheet, f, t, 1., width)?;
    let mut screen = g.surface(width, height, dpi)?;
    paint(&mut screen, sheet, f, t, height, width)?;
    Ok(screen)
}

/// Draws at the scale of the screen, or smaller if it has no room for all of it.
/// Also says at which scale.
pub fn render_to_fit<'g>(
    g: &'g Graphics,
    sheet: &Sheet,
    f: &Frame,
    light: bool,
    dpi: u32,
    room: (i32, i32),
) -> Result<(Surface<'g>, u32)> {
    let whole = render(g, sheet, f, light, dpi)?;
    let part = |room: i32, size: u32| room as f32 / size as f32;
    let part = part(room.0, whole.width).min(part(room.1, whole.height));
    if part >= 1. {
        return Ok((whole, dpi));
    }
    // Letters do not shrink in exact steps, so it leaves a little air.
    let dpi = (dpi as f32 * part * 0.98) as u32;
    Ok((render(g, sheet, f, light, dpi)?, dpi))
}

fn paint(
    s: &mut Surface,
    sheet: &Sheet,
    f: &Frame,
    t: Theme,
    height: f32,
    width: f32,
) -> Result<f32> {
    s.start(t.base);
    s.card(
        rect(0., 0., width, height.max(24.)),
        10.,
        t.paper,
        t.base,
        t.rim,
    )?;
    s.mark()?;
    let inner = width - 2. * PAD;
    let context = match sheet {
        Sheet::Ask(q) if q.waiting > 0 => format!("1 of {}", q.waiting.saturating_add(1)),
        Sheet::Account { .. } => "Vault setup".into(),
        _ => String::new(),
    };
    if !context.is_empty() {
        s.place(
            &s.text(&[(&context, 500, t.quiet, false)], 12.5, inner, RIGHT)?,
            PAD,
            27.,
        )?;
    }
    let (y, hint) = match sheet {
        Sheet::Ask(q) => route(s, q, f, t, width)?,
        Sheet::Recovery { recovery } => {
            let y = field(
                s,
                t,
                "Save your recovery code",
                "Keep a copy somewhere private. Hushkey shows it only once.",
                recovery,
                true,
            )?;
            (
                y,
                if f.copied {
                    "Other apps can read the clipboard. Clear it after saving."
                } else {
                    "You can also write it down and keep it offline."
                },
            )
        }
        Sheet::Add { add } => {
            let heading = s.text(
                &[("Add ", 450, t.body, false), (add, 600, t.ink, true)],
                18.,
                inner,
                CENTER,
            )?;
            s.place(&heading, PAD, 55. + heading.h / 2.)?;
            let typed = f.filled.then_some(("••••••••••••", 20., false));
            let y = entry(
                s,
                t,
                55. + heading.h + 22.,
                typed,
                "Type a key or paste it here",
            )?;
            (y, "The value stays hidden while you enter it.")
        }
        Sheet::Code { .. } => {
            let y = heading(
                s,
                t,
                "Enter your recovery code",
                "It is the one you saved from Hushkey.",
            )?;
            let typed = f.filled.then_some((f.code.as_str(), 17., true));
            let y = entry(s, t, y, typed, "Type the code or paste it here")?;
            (y, "You get a new code next. This one will not work again.")
        }
        Sheet::Account { .. } => {
            let y = heading(
                s,
                t,
                "Windows Hello is unavailable",
                "You can lock this vault with your Windows account alone.\n\
                 Apps running as you could unlock it, too.",
            )?;
            (
                y,
                "Hold Use my account to continue, or cancel and set up Windows Hello.",
            )
        }
        Sheet::Undo { undo } => {
            let y = field(
                s,
                t,
                "Put the real keys back?",
                "Anyone who can read these files will be able to see the keys.",
                &undo.join("\n"),
                false,
            )?;
            (y, "Hold Restore keys to continue.")
        }
        Sheet::Export { export, .. } => {
            let y = field(
                s,
                t,
                "Copy the real key?",
                "Other apps can read it from your clipboard.",
                export,
                false,
            )?;
            (y, "Hold Copy to clipboard to continue.")
        }
        Sheet::Delete { delete, by_new } => {
            let (title, about, hold) = match by_new {
                true => (
                    "Replace this key?",
                    "The one in the vault now will be gone.",
                    "Hold Replace key to continue.",
                ),
                false => (
                    "Delete this key?",
                    "There is no way back.",
                    "Hold Delete key to continue.",
                ),
            };
            (field(s, t, title, about, delete, false)?, hold)
        }
    };
    let choices = f.choices(sheet);
    let w = (inner + 8.) / choices.len() as f32 - 8.;
    let mut h: f32 = if choices[0].2.is_empty() && choices.last().unwrap().2.is_empty() {
        44.
    } else {
        56.
    };
    let mut hits = vec![];
    let secondary =
        |subtitle: &str, body| s.text(&[(subtitle, 400, body, false)], 11.75, w - 12., CENTER);
    for (_, _, subtitle) in &choices {
        if !subtitle.is_empty() {
            h = h.max(40. + secondary(subtitle, t.body)?.h);
        }
    }
    for (i, &(action, title, ref subtitle)) in choices.iter().enumerate() {
        let r = rect(PAD + i as f32 * (w + 8.), y, w, h);
        let selected = f.pressed == Some(action);
        let enabled = f.enabled(action);
        if enabled {
            hits.push((action, r));
        }
        let focus = f.focus == Some(action);
        let hover = f.hover == Some(action);
        let rim = if focus {
            t.ink
        } else if hover && enabled {
            t.track
        } else {
            t.rim
        };
        s.card(
            r,
            9.,
            if selected { t.foot } else { t.cap },
            if selected { t.cap } else { t.foot },
            rim,
        )?;
        let label = |ink, body| -> Result<()> {
            let title = s.text(&[(title, 600, ink, false)], 14., w, CENTER)?;
            if subtitle.is_empty() {
                return s.place(&title, r.left, y + h / 2.);
            }
            s.place(&title, r.left, y + 19.)?;
            let subtitle = secondary(subtitle, body)?;
            s.place(&subtitle, r.left + 6., y + 30. + subtitle.h / 2.)
        };
        label(
            if enabled || f.result == Some(action) {
                t.ink
            } else {
                t.quiet
            },
            t.body,
        )?;
        let part = match f.result == Some(action) {
            true => 1.,
            false if selected => f.progress,
            false => 0.,
        };
        if part > 0. {
            s.clip(rect(r.left, y, w * part, h));
            s.card(r, 9., t.ink, t.ink, t.ink)?;
            label(t.base, t.paper)?;
            s.unclip();
        }
    }
    s.hits = hits;
    let hint = if !f.notice.is_empty() { f.notice } else { hint };
    let text = s.text(
        &[(
            hint,
            430,
            if f.notice.is_empty() { t.quiet } else { t.body },
            false,
        )],
        12.5,
        inner,
        CENTER,
    )?;
    s.place(&text, PAD, y + h + 12. + text.h / 2.)?;
    s.finish()?;
    Ok((y + h + 12. + text.h + 17.).ceil())
}

fn heading(s: &Surface, t: Theme, title: &str, detail: &str) -> Result<f32> {
    let inner = WIDTH - 2. * PAD;
    let title = s.text(&[(title, 600, t.ink, false)], 19., inner, CENTER)?;
    s.place(&title, PAD, 69.)?;
    let detail = s.text(&[(detail, 400, t.body, false)], 14., inner, CENTER)?;
    s.place(&detail, PAD, 88. + detail.h / 2.)?;
    Ok(88. + detail.h + 22.)
}

/// A field to type in, and what is in it so far: the text, its size, and whether
/// it is a code.
fn entry(
    s: &Surface,
    t: Theme,
    y: f32,
    typed: Option<(&str, f32, bool)>,
    hint: &str,
) -> Result<f32> {
    let inner = WIDTH - 2. * PAD;
    let edge = if typed.is_some() { t.warm } else { t.track };
    s.card(rect(PAD, y, inner, 50.), 9., t.base, t.base, edge)?;
    let (text, size, ink, is_code) = match typed {
        Some((text, size, is_code)) => (text, size, t.ink, is_code),
        None => (hint, 14., t.quiet, false),
    };
    let text = s.text(&[(text, 450, ink, is_code)], size, inner - 32., CENTER)?;
    s.place(&text, PAD + 16., y + 25.)?;
    Ok(y + 50. + 22.)
}

fn field(
    s: &Surface,
    t: Theme,
    title: &str,
    detail: &str,
    value: &str,
    secret: bool,
) -> Result<f32> {
    let inner = WIDTH - 2. * PAD;
    let y = heading(s, t, title, detail)?;
    let value = s.text(
        &[(value, 550, t.ink, true)],
        if secret { 17. } else { 16. },
        inner - 32.,
        CENTER,
    )?;
    let height = value.h + 32.;
    s.card(rect(PAD, y, inner, height), 9., t.key, t.key, EDGE)?;
    s.place(&value, PAD + 16., y + height / 2.)?;
    Ok(y + height + 24.)
}

fn route(
    s: &Surface,
    q: &Question,
    f: &Frame,
    t: Theme,
    width: f32,
) -> Result<(f32, &'static str)> {
    let inner = width - 2. * PAD;
    let handed = q.standing == Standing::HandedOver;
    let hello = q.standing == Standing::EveryTime;
    let mut title = vec![];
    if let Some(asker) = &q.asker {
        title.extend([
            (asker.as_str(), 600, t.ink, false),
            (" wants ", 400, t.body, false),
        ]);
    }
    title.push((q.executable(), 600, t.ink, true));
    title.push((
        match (q.asker.is_some(), handed) {
            (true, true) => " to receive this key",
            (false, true) => " wants the real key",
            (true, false) => " to use this key",
            _ => " wants to use this key",
        },
        400,
        t.body,
        false,
    ));
    let headline = s.text(&title, 18., inner, CENTER)?;
    s.place(&headline, PAD, 52. + headline.h / 2.)?;
    let mut y = 52. + headline.h + 26.;
    let col = inner / 2. - 10.;
    let progress = if f.expired { 0. } else { f.progress };
    // Keep the entire destination on a single line, including multi-label suffixes.
    let host = |size, width| {
        s.text(
            &[(
                &q.host,
                600,
                if progress >= 1. { t.warm } else { t.ink },
                true,
            )],
            size,
            width,
            RIGHT,
        )
    };
    let measure = if handed { 0. } else { host(14., 8192.)?.w };
    let stack = measure > col;
    let size = if measure > inner { 12. } else { 14. };
    let cmd = s.text(
        &[
            (q.executable(), 600, t.ink, true),
            (" ", 400, t.body, true),
            (&q.args, 400, t.body, true),
        ],
        14.,
        if handed || stack { inner } else { col },
        LEFT,
    )?;
    if stack {
        s.place(&cmd, PAD, y + cmd.h / 2.)?;
        y += cmd.h + 6.;
        let d = host(size, inner)?;
        s.place(&d, PAD, y + d.h / 2.)?;
        y += d.h;
    } else {
        y += cmd.h;
        s.place(&cmd, PAD, y - cmd.h / 2.)?;
        if !handed {
            let d = host(size, col)?;
            s.place(&d, width - PAD - col, y - d.h / 2.)?;
        }
    }
    let max = inner - 152.;
    let key = s.text(&[(&q.key, 600, t.ink, true)], 15., max, CENTER)?;
    let w = (key.w + 32.).max(102.);
    let x = if handed {
        width - PAD - w
    } else {
        (width - w) / 2.
    };
    let h = key.h + 18.;
    y += 10.;
    let mid = y + h / 2.;
    let arrow = |from: f32, to: f32, dashed: bool| -> Result<()> {
        let dir = (to - from).signum();
        let end = to - dir * 2.;
        let c = if !dashed && progress >= 1. {
            t.warm
        } else {
            t.track
        };
        s.line(
            pt(from, mid),
            pt(end, mid),
            c,
            if dashed { 1.25 } else { 1.75 },
            dashed,
        )?;
        if !dashed && progress > 0. {
            s.line(
                pt(from, mid),
                pt(from + (end - from) * progress, mid),
                t.warm,
                2.,
                false,
            )?;
        }
        for dy in [-4.25, 4.25] {
            s.line(
                pt(to - dir * 5.5, mid + dy),
                pt(to - dir, mid),
                c,
                1.6,
                false,
            )?;
        }
        Ok(())
    };
    arrow(x - 12., PAD, !handed)?;
    if !handed {
        arrow(width - x + 12., width - PAD, false)?;
    }
    s.card(rect(x, y, w, h), 9., t.key, t.key, EDGE)?;
    s.place(&key, x + (w - max) / 2., mid)?;
    y += h + 18.;
    let left = if handed {
        "gets the real key and can keep it"
    } else {
        "gets a stand-in"
    };
    s.place(
        &s.text(
            &[(left, 450, if handed { t.warning } else { t.quiet }, false)],
            12.5,
            inner,
            LEFT,
        )?,
        PAD,
        y,
    )?;
    if !handed {
        s.place(
            &s.text(
                &[("receives the real key", 450, t.quiet, false)],
                12.5,
                inner,
                RIGHT,
            )?,
            PAD,
            y,
        )?;
    }
    y += 28.;
    s.line(pt(PAD, y), pt(width - PAD, y), t.line, 1., false)?;
    y += 14.;
    let signer = match &q.signer {
        Some(signer) => s.text(
            &[
                ("Signed by ", 400, t.quiet, false),
                (signer, 500, t.body, false),
            ],
            12.5,
            inner,
            LEFT,
        )?,
        None => s.text(
            &[("Publisher unknown", 500, t.warning, false)],
            12.5,
            inner,
            LEFT,
        )?,
    };
    s.place(&signer, PAD, y + signer.h / 2.)?;
    let folder = s.text(&[(&q.folder, 450, t.body, true)], 12.5, inner, RIGHT)?;
    if signer.w + folder.w + 20. <= inner {
        s.place(&folder, PAD, y + signer.h / 2.)?;
        y += signer.h.max(folder.h);
    } else {
        y += signer.h + 5.;
        s.place(
            &s.text(&[(&q.folder, 450, t.body, true)], 12.5, inner, LEFT)?,
            PAD,
            y + folder.h / 2.,
        )?;
        y += folder.h;
    }
    if q.executable() != q.program {
        let path = s.text(&[(&q.program, 450, t.body, true)], 12.5, inner, LEFT)?;
        y += 5.;
        s.place(&path, PAD, y + path.h / 2.)?;
        y += path.h;
    }
    let late = format!("Asked at {}. This request expired.", f.time);
    let warning = if f.expired {
        &late
    } else if hello && q.temporary() {
        "Temporary location. After you hold Once, confirm with Windows Hello."
    } else if q.temporary() {
        "Temporary location. Access cannot be saved here."
    } else if hello {
        "Confirm each request with Windows Hello after you hold Once."
    } else {
        ""
    };
    if !warning.is_empty() {
        y += 7.;
        let line = s.text(
            &[(
                warning,
                500,
                if hello && !f.expired && !q.temporary() {
                    t.body
                } else {
                    t.warning
                },
                false,
            )],
            13.,
            inner,
            LEFT,
        )?;
        s.place(&line, PAD, y + line.h / 2.)?;
        y += line.h;
    }
    let hint = match f.result {
        Some(Action::Dismiss) => "Dismissed. Access has not changed.",
        Some(Action::No) => "Refused. Nothing was sent.",
        Some(Action::Project) => "Approved for this folder.",
        Some(_) if hello => "Approved once. Windows Hello is next.",
        Some(_) => "Approved until this run ends.",
        None if f.expired && q.project() => {
            "Hold This project to allow future requests in this folder."
        }
        None if f.expired => "Ask the program to try again.",
        None if q.project() => "Hold Once or This project to allow.",
        None => "Hold Once to allow.",
    };
    Ok((y + 17., hint))
}

pub fn redraw(s: &mut Surface, sheet: &Sheet, f: &Frame, light: bool, dpi: u32) -> Result<()> {
    let t = if light { LIGHT } else { DARK };
    paint(
        s,
        sheet,
        f,
        t,
        s.height as f32 * 96. / dpi as f32,
        s.width as f32 * 96. / dpi as f32,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 768 pixels at 100%, or 1080 at 150%, without the taskbar.
    const SMALL_SCREEN: f32 = 670.;

    #[test]
    fn every_window_fits_a_small_screen_with_the_longest_texts() {
        let graphics = Graphics::new().unwrap();
        let long = |letters: usize| format!(r"C:\{}", r"folder-name\".repeat(letters / 12));
        let question = Question {
            asker: Some("Claude Code".into()),
            signer: Some("A Company With a Very Long Registered Name GmbH & Co. KG".into()),
            program: long(255) + "python.exe",
            args: "argument ".repeat(33),
            key: "K".repeat(100),
            host: format!("{}.example.com", "name-of-a-region.".repeat(3)),
            folder: long(255) + "project",
            standing: Standing::StandIn,
            waiting: 2,
        };
        let key = question.key.clone();
        let handed = Question {
            standing: Standing::HandedOver,
            ..question.clone()
        };
        let sheets = [
            ("ask", Sheet::Ask(question)),
            ("handed", Sheet::Ask(handed)),
            ("add", Sheet::Add { add: key.clone() }),
            (
                "export",
                Sheet::Export {
                    export: key.clone(),
                    then_hello: true,
                },
            ),
            (
                "delete",
                Sheet::Delete {
                    delete: key,
                    by_new: true,
                },
            ),
            ("undo", Sheet::undo(&vec![long(255); 60])),
        ];
        for (name, sheet) in sheets {
            let surface = render(&graphics, &sheet, &Frame::default(), true, 96).unwrap();
            assert!(
                surface.height as f32 <= SMALL_SCREEN,
                "{name}: {}",
                surface.height
            );
            for (dpi, room) in [(192, (1366, 720)), (240, (1920, 1032)), (144, (1024, 720))] {
                let frame = Frame::default();
                let (surface, dpi) =
                    render_to_fit(&graphics, &sheet, &frame, true, dpi, room).unwrap();
                let size = (surface.width as i32, surface.height as i32);
                assert!(size.0 <= room.0 && size.1 <= room.1, "{name}: {size:?}");
                assert!(dpi >= 96, "{name}: too small to read at {dpi}");
            }
        }
    }
}
