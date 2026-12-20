//! The same Direct2D surface backs the window and the review PNGs.
use super::model::Action;
pub use windows::Win32::Graphics::DirectWrite::{
    DWRITE_TEXT_ALIGNMENT as Align, DWRITE_TEXT_ALIGNMENT_CENTER as CENTER,
    DWRITE_TEXT_ALIGNMENT_LEADING as LEFT, DWRITE_TEXT_ALIGNMENT_TRAILING as RIGHT,
};
use windows::{
    Win32::{
        Foundation::*,
        Graphics::{
            Direct2D::{Common::*, *},
            DirectWrite::*,
            Dxgi::Common::*,
            Gdi::*,
        },
    },
    core::{Error, Interface, Result, w},
};
use windows_numerics::Vector2;
use zeroize::Zeroizing;

pub type Rect = D2D_RECT_F;
pub fn rect(x: f32, y: f32, w: f32, h: f32) -> Rect {
    Rect {
        left: x,
        top: y,
        right: x + w,
        bottom: y + h,
    }
}
pub fn pt(x: f32, y: f32) -> Vector2 {
    Vector2 { x, y }
}
fn color(rgb: u32, a: f32) -> D2D1_COLOR_F {
    let channel = |i: u32| ((rgb >> i) & 255) as f32 / 255.;
    D2D1_COLOR_F {
        r: channel(16),
        g: channel(8),
        b: channel(0),
        a,
    }
}

pub struct Graphics {
    d2d: ID2D1Factory1,
    dw: IDWriteFactory5,
    loader: IDWriteInMemoryFontFileLoader,
    fonts: IDWriteFontCollection1,
    bird: ID2D1PathGeometry1,
    dash: ID2D1StrokeStyle1,
}

pub struct Surface<'a> {
    g: &'a Graphics,
    rt: ID2D1DCRenderTarget,
    pub bitmap: Bitmap,
    pub width: u32,
    pub height: u32,
    pub hits: Vec<(Action, Rect)>,
}

pub type Run<'a> = (&'a str, i32, u32, bool);
pub struct Text {
    layout: IDWriteTextLayout,
    pub w: f32,
    pub h: f32,
}

// SAFETY: all interfaces are used on the one COM thread that created them.
// The two font buffers live for the lifetime of the process.
impl Graphics {
    pub fn new() -> Result<Self> {
        unsafe {
            let d2d: ID2D1Factory1 = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)?;
            let dw: IDWriteFactory5 = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)?;
            let loader = dw.CreateInMemoryFontFileLoader()?;
            dw.RegisterFontFileLoader(&loader)?;
            let builder = dw.CreateFontSetBuilder()?;
            for data in [
                include_bytes!("../../assets/fonts/Geist.ttf").as_slice(),
                include_bytes!("../../assets/fonts/GeistMono.ttf").as_slice(),
            ] {
                let file = loader.CreateInMemoryFontFileReference(
                    &dw,
                    data.as_ptr().cast(),
                    data.len() as u32,
                    None,
                )?;
                builder.AddFontFile(&file)?;
            }
            let fonts = dw.CreateFontCollectionFromFontSet(&builder.CreateFontSet()?)?;
            let dash = d2d.CreateStrokeStyle(
                &D2D1_STROKE_STYLE_PROPERTIES1 {
                    dashStyle: D2D1_DASH_STYLE_CUSTOM,
                    ..Default::default()
                },
                Some(&[2.8, 2.1]),
            )?;
            let bird = mark(&d2d)?;
            Ok(Self {
                d2d,
                dw,
                loader,
                fonts,
                bird,
                dash,
            })
        }
    }

    pub fn surface(&self, w: f32, h: f32, dpi: u32) -> Result<Surface<'_>> {
        let px = |v: f32| (v * dpi as f32 / 96.).ceil() as u32;
        let (width, height) = (px(w), px(h));
        if width == 0 || height == 0 || u64::from(width) * u64::from(height) > 16_777_216 {
            return Err(Error::from_hresult(E_INVALIDARG));
        }
        unsafe {
            let bitmap = Bitmap::new(width, height)?;
            let rt = self
                .d2d
                .CreateDCRenderTarget(&D2D1_RENDER_TARGET_PROPERTIES {
                    r#type: D2D1_RENDER_TARGET_TYPE_SOFTWARE,
                    pixelFormat: D2D1_PIXEL_FORMAT {
                        format: DXGI_FORMAT_B8G8R8A8_UNORM,
                        alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
                    },
                    dpiX: dpi as f32,
                    dpiY: dpi as f32,
                    ..Default::default()
                })?;
            rt.BindDC(
                bitmap.dc,
                &RECT {
                    left: 0,
                    top: 0,
                    right: width as i32,
                    bottom: height as i32,
                },
            )?;
            rt.SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
            Ok(Surface {
                g: self,
                rt,
                bitmap,
                width,
                height,
                hits: vec![],
            })
        }
    }
}

impl Drop for Graphics {
    fn drop(&mut self) {
        unsafe {
            let _ = self.dw.UnregisterFontFileLoader(&self.loader);
        }
    }
}

// The 24 px master contains only absolute moves, lines, and circular arcs.
fn mark(d2d: &ID2D1Factory1) -> Result<ID2D1PathGeometry1> {
    let svg = include_str!("../../assets/mark-24.svg");
    let path = svg
        .split(" d=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let data = path.replace(['M', 'L', 'A', 'Z'], " ");
    let mut nums = data
        .split_ascii_whitespace()
        .map(|n| n.parse::<f32>().unwrap());
    let mut n = || nums.next().unwrap();
    // The lowest tooth stands on the left edge of the text.
    let p = |x, y| pt(x + 23.33, y + 15.);
    unsafe {
        let bird = d2d.CreatePathGeometry()?;
        let sink = bird.Open()?;
        for c in path.chars().filter(char::is_ascii_alphabetic) {
            match c {
                'M' => sink.BeginFigure(p(n(), n()), D2D1_FIGURE_BEGIN_FILLED),
                'L' => sink.AddLine(p(n(), n())),
                'A' => sink.AddArc(&D2D1_ARC_SEGMENT {
                    size: D2D_SIZE_F {
                        width: n(),
                        height: n(),
                    },
                    rotationAngle: n(),
                    arcSize: D2D1_ARC_SIZE(n() as i32),
                    sweepDirection: D2D1_SWEEP_DIRECTION(n() as i32),
                    point: p(n(), n()),
                }),
                'Z' => sink.EndFigure(D2D1_FIGURE_END_CLOSED),
                _ => unreachable!(),
            }
        }
        sink.Close()?;
        Ok(bird)
    }
}

impl Surface<'_> {
    pub fn start(&mut self, base: u32) {
        self.hits.clear();
        unsafe {
            self.rt.BeginDraw();
            self.rt.Clear(Some(&color(base, 1.)));
        }
    }
    pub fn finish(&self) -> Result<()> {
        unsafe { self.rt.EndDraw(None, None) }
    }
    fn brush(&self, c: u32) -> Result<ID2D1SolidColorBrush> {
        unsafe { self.rt.CreateSolidColorBrush(&color(c, 1.), None) }
    }

    pub fn text(&self, runs: &[Run], size: f32, width: f32, align: Align) -> Result<Text> {
        let chars = Zeroizing::new(
            runs.iter()
                .flat_map(|r| r.0.encode_utf16())
                .collect::<Vec<_>>(),
        );
        unsafe {
            let base = self.g.dw.CreateTextFormat(
                w!("Geist"),
                &self.g.fonts,
                DWRITE_FONT_WEIGHT_NORMAL,
                DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_STRETCH_NORMAL,
                size,
                w!("en-us"),
            )?;
            base.SetTextAlignment(align)?;
            base.SetWordWrapping(DWRITE_WORD_WRAPPING_EMERGENCY_BREAK)?;
            base.cast::<IDWriteTextFormat1>()?
                .SetFontFallback(&self.g.dw.GetSystemFontFallback()?)?;
            let layout = self.g.dw.CreateTextLayout(&chars, &base, width, 65536.)?;
            let mut start = 0;
            for &(s, weight, c, mono) in runs {
                let length = s.encode_utf16().count() as u32;
                if length == 0 {
                    continue;
                }
                let range = DWRITE_TEXT_RANGE {
                    startPosition: start,
                    length,
                };
                if mono {
                    layout.SetFontFamilyName(w!("Geist Mono"), range)?;
                }
                layout.SetFontWeight(DWRITE_FONT_WEIGHT(weight), range)?;
                layout.SetDrawingEffect(&self.brush(c)?, range)?;
                start += length;
            }
            let mut m = DWRITE_TEXT_METRICS::default();
            layout.GetMetrics(&mut m)?;
            Ok(Text {
                layout,
                w: m.width.ceil(),
                h: m.height.ceil(),
            })
        }
    }
    pub fn place(&self, text: &Text, x: f32, cy: f32) -> Result<()> {
        unsafe {
            self.rt.DrawTextLayout(
                pt(x, cy - text.h / 2.),
                &text.layout,
                &self.brush(0)?,
                D2D1_DRAW_TEXT_OPTIONS_NONE,
            );
        }
        Ok(())
    }
    pub fn mark(&self) -> Result<()> {
        unsafe {
            self.rt
                .FillGeometry(&self.g.bird, &self.brush(0xf23f2b)?, None);
        }
        Ok(())
    }
    pub fn line(&self, a: Vector2, b: Vector2, c: u32, width: f32, dashed: bool) -> Result<()> {
        unsafe {
            let brush = self.brush(c)?;
            if dashed {
                self.rt.DrawLine(a, b, &brush, width, &self.g.dash);
            } else {
                self.rt.DrawLine(a, b, &brush, width, None);
            }
        }
        Ok(())
    }
    pub fn card(&self, r: Rect, radius: f32, top: u32, bottom: u32, border: u32) -> Result<()> {
        unsafe {
            let stops = [
                D2D1_GRADIENT_STOP {
                    position: 0.,
                    color: color(top, 1.),
                },
                D2D1_GRADIENT_STOP {
                    position: 1.,
                    color: color(bottom, 1.),
                },
            ];
            let collection = self.rt.CreateGradientStopCollection(
                &stops,
                D2D1_GAMMA_2_2,
                D2D1_EXTEND_MODE_CLAMP,
            )?;
            let grad = self.rt.CreateLinearGradientBrush(
                &D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES {
                    startPoint: pt(r.left, r.top),
                    endPoint: pt(r.left, r.bottom),
                },
                None,
                &collection,
            )?;
            let inside = rect(
                r.left + 0.5,
                r.top + 0.5,
                r.right - r.left - 1.,
                r.bottom - r.top - 1.,
            );
            let shape = D2D1_ROUNDED_RECT {
                rect: inside,
                radiusX: radius - 0.5,
                radiusY: radius - 0.5,
            };
            self.rt.FillRoundedRectangle(&shape, &grad);
            self.rt
                .DrawRoundedRectangle(&shape, &self.brush(border)?, 1., None);
        }
        Ok(())
    }
    pub fn clip(&self, r: Rect) {
        unsafe {
            self.rt.PushAxisAlignedClip(&r, D2D1_ANTIALIAS_MODE_ALIASED);
        }
    }
    pub fn unclip(&self) {
        unsafe {
            self.rt.PopAxisAlignedClip();
        }
    }
}

pub struct Bitmap {
    pub dc: HDC,
    image: HBITMAP,
    original: HGDIOBJ,
    bits: *mut u8,
    len: usize,
}

impl Bitmap {
    fn new(w: u32, h: u32) -> Result<Self> {
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w as i32,
                biHeight: -(h as i32),
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        unsafe {
            let mut data = std::ptr::null_mut();
            let image = CreateDIBSection(None, &bmi, DIB_RGB_COLORS, &mut data, None, 0)?;
            let dc = CreateCompatibleDC(None);
            // Cleaning up can change the error that Windows keeps.
            if dc.is_invalid() {
                let error = Error::from_thread();
                let _ = DeleteObject(HGDIOBJ(image.0));
                return Err(error);
            }
            let original = SelectObject(dc, HGDIOBJ(image.0));
            if original.is_invalid() {
                let error = Error::from_thread();
                let _ = DeleteDC(dc);
                let _ = DeleteObject(HGDIOBJ(image.0));
                return Err(error);
            }
            Ok(Self {
                dc,
                image,
                original,
                bits: data.cast(),
                len: (w * h * 4) as usize,
            })
        }
    }

    pub fn pixels(&self) -> Vec<u8> {
        unsafe {
            let _ = GdiFlush();
            std::slice::from_raw_parts(self.bits, self.len).to_vec()
        }
    }
}

impl Drop for Bitmap {
    fn drop(&mut self) {
        unsafe {
            let _ = GdiFlush();
            zeroize::Zeroize::zeroize(std::slice::from_raw_parts_mut(self.bits, self.len));
            SelectObject(self.dc, self.original);
            let _ = DeleteObject(HGDIOBJ(self.image.0));
            let _ = DeleteDC(self.dc);
        }
    }
}
