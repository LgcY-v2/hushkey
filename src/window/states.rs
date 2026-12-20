//! Render review images without creating a window, using only invented requests.
pub mod model;
pub mod paint;
pub mod ui;

use hushkey::who;
use model::*;
use paint::*;
use std::{
    path::{Path, PathBuf},
    ptr::null,
};
use windows::{
    Win32::{Foundation::GENERIC_WRITE, Graphics::Imaging::*, System::Com::*},
    core::{HSTRING, Result},
};

fn fixture(name: &str) -> (Sheet, Frame) {
    let mut q = Question {
        asker: Some("Claude Code".into()),
        signer: Some("Python Software Foundation".into()),
        program: r"C:\Program Files\Python314\python.exe".into(),
        args: "deploy.py".into(),
        key: "OPENAI_API_KEY".into(),
        host: "api.openai.com".into(),
        folder: r"C:\code\storefront".into(),
        standing: Standing::StandIn,
        waiting: 0,
    };
    let mut f = Frame {
        time: "14:06".into(),
        ..Default::default()
    };
    match name {
        "question" => (),
        "account" => return (Sheet::Account { account_only: true }, f),
        "undo" => {
            return (
                Sheet::Undo {
                    undo: vec![
                        r"C:\Work\storefront\.env".into(),
                        r"C:\Work\storefront\.env.local".into(),
                    ],
                },
                f,
            );
        }
        "path" => {
            q.program =
                r"C:\Users\Jordan\AppData\Local\Programs\Python\Python314\python.exe".into();
            q.folder = r"C:\Work\storefront".into();
        }
        "long" => {
            q.asker = None;
            q.program = "storefront-deploy-production.exe".into();
            q.args = "--project marketing --target production".into();
            q.key = "STOREFRONT_PRODUCTION_DEPLOYMENT_API_TOKEN".into();
            q.host = "storefront-production.eu-central-1.deployments.example.com".into();
            q.folder = r"C:\Work\Storefront\国际化\production\deployments\eu-central-1".into();
        }
        "unusual" => {
            q.signer = None;
            q.folder = r"C:\Users\Jordan\AppData\Local\Temp".into();
        }
        "handover" => {
            q.program = r"C:\Program Files\PostgreSQL\18\bin\psql.exe".into();
            q.args = "storefront".into();
            q.key = "PGPASSWORD".into();
            q.host.clear();
            q.signer = None;
            q.standing = Standing::HandedOver;
        }
        "hello" | "hello-next" => {
            q.standing = Standing::EveryTime;
            if name == "hello-next" {
                f.result = Some(Action::Once);
            }
        }
        "waiting" => q.waiting = 3,
        "hold-start" | "hold-30" | "hold-65" | "hold-done" => {
            f.pressed = Some(Action::Once);
            f.progress = match name {
                "hold-start" => 0.,
                "hold-30" => 0.30,
                "hold-65" => 0.65,
                _ => 1.,
            };
        }
        "project" => {
            f.pressed = Some(Action::Project);
            f.progress = 0.55;
        }
        "released" => f.notice = "Keep holding to allow.",
        "keyboard" => f.focus = Some(Action::Once),
        "allowed" => f.result = Some(Action::Once),
        "refused" => f.result = Some(Action::No),
        "expired" => {
            f.expired = true;
            q.waiting = 2;
        }
        "expired-once" => {
            f.expired = true;
            q.standing = Standing::EveryTime;
        }
        "recovery" | "copied" => {
            f.copied = name == "copied";
            return (
                Sheet::Recovery {
                    recovery: "FAKE0-T7DK9-XK46X-Q332B-P9TG2".into(),
                },
                f,
            );
        }
        "add" | "hidden" => {
            f.filled = name == "hidden";
            return (Sheet::Add { add: q.key }, f);
        }
        "code" | "code-typed" => {
            f.filled = name == "code-typed";
            f.code = "FAKE0-T7DK9-XK46X-Q332B-P9TG2".to_owned().into();
            return (Sheet::Code { enter_code: true }, f);
        }
        "export" | "export-account" => {
            let then_hello = name == "export";
            return (
                Sheet::Export {
                    export: q.key,
                    then_hello,
                },
                f,
            );
        }
        "delete" | "replace" => {
            let by_new = name == "replace";
            return (
                Sheet::Delete {
                    delete: q.key,
                    by_new,
                },
                f,
            );
        }
        _ => unreachable!(),
    }
    if matches!(f.result, Some(Action::Once)) {
        f.pressed = f.result;
        f.progress = 1.;
    }
    (Sheet::Ask(q), f)
}

fn save(wic: &IWICImagingFactory, s: &Surface, path: &Path) -> Result<()> {
    unsafe {
        let stream = wic.CreateStream()?;
        stream.InitializeFromFilename(&HSTRING::from(path), GENERIC_WRITE.0)?;
        let enc = wic.CreateEncoder(&GUID_ContainerFormatPng, null())?;
        enc.Initialize(&stream, WICBitmapEncoderNoCache)?;
        let mut frame = None;
        enc.CreateNewFrame(&mut frame, std::ptr::null_mut())?;
        let frame = frame.unwrap();
        frame.Initialize(None)?;
        frame.SetSize(s.width, s.height)?;
        let mut fmt = GUID_WICPixelFormat32bppBGRA;
        frame.SetPixelFormat(&mut fmt)?;
        let mut data = s.bitmap.pixels();
        for px in data.as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
        frame.WritePixels(s.height, s.width * 4, &data)?;
        frame.Commit()?;
        enc.Commit()
    }
}

fn run(folder: &Path) -> Result<usize> {
    let g = Graphics::new()?;
    let wic: IWICImagingFactory =
        unsafe { CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER)? };
    let mut count = 0;
    for name in [
        "question",
        "account",
        "undo",
        "long",
        "path",
        "handover",
        "expired",
        "unusual",
        "hello",
        "hello-next",
        "waiting",
        "hold-start",
        "hold-30",
        "hold-65",
        "hold-done",
        "project",
        "released",
        "keyboard",
        "allowed",
        "refused",
        "expired-once",
        "recovery",
        "copied",
        "add",
        "hidden",
        "code",
        "code-typed",
        "export",
        "export-account",
        "delete",
        "replace",
    ] {
        let (sheet, f) = fixture(name);
        assert!(sheet.valid());
        for (theme, light) in [("dark", false), ("light", true)] {
            for scale in [100, 125, 150, 200] {
                let s = ui::render(&g, &sheet, &f, light, 96 * scale / 100)?;
                let file = folder.join(format!("{name}-{theme}-{scale}.png"));
                save(&wic, &s, &file)?;
                count += 1;
            }
        }
    }
    // A hold on Once, for the moving picture of the README.
    let (sheet, mut f) = fixture("question");
    f.hover = Some(Action::Once);
    for step in 0..=16 {
        f.pressed = (step > 0).then_some(Action::Once);
        f.progress = step as f32 / 16.;
        for (theme, light) in [("dark", false), ("light", true)] {
            let s = ui::render(&g, &sheet, &f, light, 192)?;
            save(
                &wic,
                &s,
                &folder.join(format!("moving-{theme}-{step:02}.png")),
            )?;
            count += 1;
        }
    }
    Ok(count)
}

fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let folder = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").unwrap_or("target".into()))
                .join("window-states")
        });
    std::fs::create_dir_all(&folder)?;
    unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok()? };
    let count = run(&folder);
    unsafe { CoUninitialize() };
    println!("Wrote {} pictures to {}", count?, folder.display());
    Ok(())
}
