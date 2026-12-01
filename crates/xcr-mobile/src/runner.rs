//! The `winit` + `wgpu` + `egui` event loop shared by Android, iOS and the desktop preview.
//!
//! Mobile lifecycle rules this follows:
//!
//! - Nothing GPU-related exists before the first `Resumed`. Android has no native window until
//!   then, so the window, adapter, device and surface are all created there.
//! - On `Suspended` the OS destroys the native surface (Android) or may evict GPU memory (iOS).
//!   The `wgpu::Surface` is dropped and the next `Resumed` makes a fresh one against the same
//!   device, so the egui textures and UI state survive a trip to the background.
//! - The wallet controller is told about both, so it stops polling in the background and can
//!   lock itself after [`crate::core::AUTO_LOCK_AFTER_SECS`].

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::window::{Window, WindowAttributes, WindowId};

use crate::core::Controller;
use crate::ui::MobileApp;

/// Re-exported so platform crates can pick GPU backends without depending on wgpu.
pub use wgpu::Backends;

/// Safe-area insets in egui points (logical pixels): the status bar, notch, home indicator and
/// gesture bar the UI must keep clear of.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Insets {
    pub top: f32,
    pub bottom: f32,
    pub left: f32,
    pub right: f32,
}

/// A short vibration the app asks for (`docs/DESIGN.md` §8): a light tick on a selection
/// change, a success pattern after something went through, a warning pattern on a refusal.
/// Platforms play nothing when the system has haptics turned off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Haptic {
    Selection,
    Success,
    Warning,
}

/// The few things that really differ per OS. Everything else is shared.
pub trait Platform: 'static {
    /// A private, persistent directory for the wallet file and settings.
    fn data_dir(&self) -> PathBuf;

    /// Areas covered by system UI, in logical points.
    fn safe_area(&self, _window: &Window) -> Insets {
        Insets::default()
    }

    /// Shows the offline demo wallet instead of the real one (the desktop preview's
    /// `XCR_MOBILE_DEMO=1`). Nothing in demo mode touches the network or a key.
    fn demo(&self) -> bool {
        false
    }

    /// Reads text from the system clipboard, for Paste buttons.
    fn get_clipboard(&self) -> Option<String> {
        None
    }

    /// Puts text on the system clipboard. The desktop preview leaves this to egui-winit.
    fn set_clipboard(&self, _text: &str) {}

    /// The camera, for scanning QR codes. Without one the Scan button is hidden.
    fn camera(&self) -> Option<Arc<dyn crate::core::Camera>> {
        None
    }

    /// The hardware-backed secret store (iOS Keychain, Android Keystore). Without one the
    /// wallet is protected by the passcode alone and biometric unlock is off.
    fn secure_store(&self) -> Option<Arc<dyn crate::core::SecureStore>> {
        None
    }

    /// Charging, network, battery and heat readings, for phone mining. Without them the Earn
    /// screen says mining isn't available on this device.
    fn device_sensors(&self) -> Option<Arc<dyn crate::core::mining::DeviceSensors>> {
        None
    }

    fn window_attributes(&self) -> WindowAttributes {
        Window::default_attributes().with_title("Credits")
    }

    fn backends(&self) -> wgpu::Backends {
        wgpu::Backends::all()
    }

    /// Plays a haptic. The default plays nothing; `docs/MOBILE.md` says what each phone does.
    fn haptic(&self, _haptic: Haptic) {}

    /// The system asks for less motion (iOS Reduce Motion, Android "Remove animations").
    fn reduce_motion(&self) -> bool {
        false
    }

    /// The system text size as a factor of the default (Dynamic Type, Android font scale).
    /// The whole UI is zoomed by it, up to 2, so text grows without clipping.
    fn text_scale(&self) -> f32 {
        1.0
    }
}

/// Derives insets from the window's inner rectangle. On iOS winit reports the safe area as the
/// inner position and size, so this gives the notch and home-indicator insets.
pub fn insets_from_inner_rect(window: &Window) -> Insets {
    let scale = window.scale_factor() as f32;
    let outer = window.outer_size();
    let inner = window.inner_size();
    let (Ok(ip), Ok(op)) = (window.inner_position(), window.outer_position()) else {
        return Insets::default();
    };
    let left = (ip.x - op.x).max(0) as f32;
    let top = (ip.y - op.y).max(0) as f32;
    let right = (outer.width as f32 - inner.width as f32 - left).max(0.0);
    let bottom = (outer.height as f32 - inner.height as f32 - top).max(0.0);
    Insets {
        top: top / scale,
        bottom: bottom / scale,
        left: left / scale,
        right: right / scale,
    }
}

/// Runs the app until the OS closes it.
pub fn run<P: Platform>(event_loop: EventLoop<Wake>, platform: P) {
    let proxy = event_loop.create_proxy();
    let mut app = Runner::new(platform, &proxy);
    if let Err(e) = event_loop.run_app(&mut app) {
        log::error!("event loop exited with error: {e}");
    }
}

/// Wakes the event loop from a background thread (egui's repaint callback).
#[derive(Debug, Clone, Copy)]
pub struct Wake {
    delay: Duration,
}

struct Gpu {
    instance: wgpu::Instance,
    adapter: wgpu::Adapter,
    device: wgpu::Device,
    queue: wgpu::Queue,
    renderer: egui_wgpu::Renderer,
    format: wgpu::TextureFormat,
}

struct Live {
    window: Arc<Window>,
    egui: egui_winit::State,
    surface: Option<(wgpu::Surface<'static>, wgpu::SurfaceConfiguration)>,
}

struct Runner<P: Platform> {
    platform: P,
    ctx: egui::Context,
    app: Option<MobileApp>,
    gpu: Option<Gpu>,
    live: Option<Live>,
    next_repaint: Option<Instant>,
    /// The system back button was pressed since the last frame (egui-winit drops it).
    back: bool,
    /// The system's reduce-motion setting, read on every resume.
    reduce_motion: bool,
}

impl<P: Platform> Runner<P> {
    fn new(platform: P, proxy: &EventLoopProxy<Wake>) -> Self {
        let ctx = egui::Context::default();
        let p = proxy.clone();
        ctx.set_request_repaint_callback(move |info| {
            let _ = p.send_event(Wake { delay: info.delay });
        });
        Self {
            platform,
            ctx,
            app: None,
            gpu: None,
            live: None,
            next_repaint: None,
            back: false,
            reduce_motion: false,
        }
    }

    fn ensure_app(&mut self) {
        if self.app.is_none() {
            let ctx = self.ctx.clone();
            let ctrl = if self.platform.demo() {
                Controller::offline(crate::core::demo::demo_snapshot(
                    crate::core::Appearance::System,
                ))
            } else {
                Controller::start(
                    self.platform.data_dir(),
                    Arc::new(move || ctx.request_repaint()),
                    self.platform.secure_store(),
                )
            };
            ctrl.set_device_sensors(self.platform.device_sensors());
            let mut app = MobileApp::new(&self.ctx, ctrl);
            app.set_camera(self.platform.camera());
            self.app = Some(app);
        }
    }

    fn create_surface(&mut self) {
        let (Some(live), Some(gpu)) = (self.live.as_mut(), self.gpu.as_ref()) else {
            return;
        };
        let surface = match gpu.instance.create_surface(Arc::clone(&live.window)) {
            Ok(s) => s,
            Err(e) => {
                log::error!("create_surface failed: {e}");
                return;
            }
        };
        let size = live.window.inner_size();
        let caps = surface.get_capabilities(&gpu.adapter);
        let config = wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            format: gpu.format,
            width: size.width.max(1),
            height: size.height.max(1),
            present_mode: wgpu::PresentMode::Fifo,
            desired_maximum_frame_latency: 2,
            alpha_mode: caps
                .alpha_modes
                .first()
                .copied()
                .unwrap_or(wgpu::CompositeAlphaMode::Auto),
            view_formats: vec![],
        };
        surface.configure(&gpu.device, &config);
        live.surface = Some((surface, config));
    }

    fn init_gpu(&mut self, window: &Arc<Window>) -> bool {
        let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor {
            backends: self.platform.backends(),
            ..Default::default()
        });
        let Ok(surface) = instance.create_surface(Arc::clone(window)) else {
            log::error!("no surface for window");
            return false;
        };
        let Some(adapter) =
            pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
                power_preference: wgpu::PowerPreference::LowPower,
                compatible_surface: Some(&surface),
                force_fallback_adapter: false,
            }))
        else {
            log::error!("no GPU adapter");
            return false;
        };
        let (device, queue) = match pollster::block_on(adapter.request_device(
            &wgpu::DeviceDescriptor {
                label: Some("xcr-mobile"),
                required_features: wgpu::Features::empty(),
                // Mobile GPUs and the GLES fallback only promise the downlevel limits.
                required_limits:
                    wgpu::Limits::downlevel_webgl2_defaults().using_resolution(adapter.limits()),
                memory_hints: wgpu::MemoryHints::MemoryUsage,
            },
            None,
        )) {
            Ok(dq) => dq,
            Err(e) => {
                log::error!("request_device failed: {e}");
                return false;
            }
        };
        let caps = surface.get_capabilities(&adapter);
        // egui expects a non-sRGB target, otherwise colours come out washed out.
        let format = caps
            .formats
            .iter()
            .copied()
            .find(|f| !f.is_srgb())
            .or_else(|| caps.formats.first().copied())
            .unwrap_or(wgpu::TextureFormat::Bgra8Unorm);
        let renderer = egui_wgpu::Renderer::new(&device, format, None, 1, false);
        self.gpu = Some(Gpu {
            instance,
            adapter,
            device,
            queue,
            renderer,
            format,
        });
        true
    }

    fn redraw(&mut self) {
        let (Some(live), Some(gpu), Some(app)) =
            (self.live.as_mut(), self.gpu.as_mut(), self.app.as_mut())
        else {
            return;
        };
        let Some((surface, config)) = live.surface.as_ref() else {
            return;
        };

        // egui zooms by the system text scale, so lay out in points at that zoom.
        let zoom = self.ctx.zoom_factor();
        let ppp = live.window.scale_factor() as f32 * zoom;
        let mut input = live.egui.take_egui_input(&live.window);
        // Lay out against the whole surface. On iOS winit's inner size is only the safe area;
        // the UI pads itself with `insets` instead.
        input.screen_rect = Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(config.width as f32, config.height as f32) / ppp,
        ));
        let raw = self.platform.safe_area(&live.window);
        let insets = Insets {
            top: raw.top / zoom,
            bottom: raw.bottom / zoom,
            left: raw.left / zoom,
            right: raw.right / zoom,
        };
        app.set_reduce_motion(&self.ctx, self.reduce_motion);

        let back = std::mem::take(&mut self.back);
        let output = self.ctx.run(input, |ctx| app.ui(ctx, insets, back));
        if let Some(h) = app.take_haptic() {
            self.platform.haptic(h);
        }

        for cmd in &output.platform_output.commands {
            if let egui::OutputCommand::CopyText(text) = cmd {
                self.platform.set_clipboard(text);
            }
        }
        live.egui
            .handle_platform_output(&live.window, output.platform_output);
        if app.take_paste_request()
            && let Some(text) = self.platform.get_clipboard()
        {
            app.deliver_paste(&text);
            live.window.request_redraw();
        }

        let frame = match surface.get_current_texture() {
            Ok(f) => f,
            Err(wgpu::SurfaceError::Lost | wgpu::SurfaceError::Outdated) => {
                surface.configure(&gpu.device, config);
                live.window.request_redraw();
                return;
            }
            Err(e) => {
                log::warn!("dropped frame: {e}");
                return;
            }
        };
        let view = frame
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());

        let jobs = self.ctx.tessellate(output.shapes, output.pixels_per_point);
        let screen = egui_wgpu::ScreenDescriptor {
            size_in_pixels: [config.width, config.height],
            pixels_per_point: output.pixels_per_point,
        };
        for (id, delta) in &output.textures_delta.set {
            gpu.renderer
                .update_texture(&gpu.device, &gpu.queue, *id, delta);
        }
        let mut enc = gpu
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("egui"),
            });
        let extra = gpu
            .renderer
            .update_buffers(&gpu.device, &gpu.queue, &mut enc, &jobs, &screen);
        {
            let bg = app.background(&self.ctx);
            let pass = enc.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("egui"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &view,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color {
                            r: f64::from(bg.r()) / 255.0,
                            g: f64::from(bg.g()) / 255.0,
                            b: f64::from(bg.b()) / 255.0,
                            a: 1.0,
                        }),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
            });
            gpu.renderer
                .render(&mut pass.forget_lifetime(), &jobs, &screen);
        }
        gpu.queue
            .submit(extra.into_iter().chain(std::iter::once(enc.finish())));
        live.window.pre_present_notify();
        frame.present();
        for id in &output.textures_delta.free {
            gpu.renderer.free_texture(id);
        }

        let delay = output
            .viewport_output
            .get(&egui::ViewportId::ROOT)
            .map_or(Duration::MAX, |v| v.repaint_delay);
        self.schedule(delay);
    }

    fn schedule(&mut self, delay: Duration) {
        if delay.is_zero() {
            if let Some(l) = &self.live {
                l.window.request_redraw();
            }
        } else if delay < Duration::from_secs(3600) {
            let at = Instant::now() + delay;
            self.next_repaint = Some(self.next_repaint.map_or(at, |t| t.min(at)));
        }
    }
}

impl<P: Platform> ApplicationHandler<Wake> for Runner<P> {
    fn resumed(&mut self, el: &ActiveEventLoop) {
        self.ensure_app();

        if self.live.is_none() {
            let window = match el.create_window(self.platform.window_attributes()) {
                Ok(w) => Arc::new(w),
                Err(e) => {
                    log::error!("create_window failed: {e}");
                    el.exit();
                    return;
                }
            };
            if self.gpu.is_none() && !self.init_gpu(&window) {
                el.exit();
                return;
            }
            let max_tex = self
                .gpu
                .as_ref()
                .map(|g| g.device.limits().max_texture_dimension_2d as usize);
            let egui = egui_winit::State::new(
                self.ctx.clone(),
                egui::ViewportId::ROOT,
                &window,
                Some(window.scale_factor() as f32),
                None,
                max_tex,
            );
            self.live = Some(Live {
                window,
                egui,
                surface: None,
            });
        }
        // Accessibility settings can change while the app is in the background.
        self.reduce_motion = self.platform.reduce_motion();
        self.ctx
            .set_zoom_factor(self.platform.text_scale().clamp(1.0, 2.0));
        self.create_surface();
        if let Some(app) = &self.app {
            app.set_foreground(true);
        }
        if let Some(l) = &self.live {
            l.window.request_redraw();
        }
    }

    fn suspended(&mut self, _el: &ActiveEventLoop) {
        if let Some(l) = self.live.as_mut() {
            l.surface = None;
        }
        if let Some(app) = &self.app {
            app.set_foreground(false);
        }
    }

    fn user_event(&mut self, _el: &ActiveEventLoop, wake: Wake) {
        self.schedule(wake.delay);
    }

    fn window_event(&mut self, el: &ActiveEventLoop, _id: WindowId, event: WindowEvent) {
        let Some(live) = self.live.as_mut() else {
            return;
        };
        if let WindowEvent::KeyboardInput { event: key, .. } = &event
            && key.state == winit::event::ElementState::Pressed
            && key.logical_key
                == winit::keyboard::Key::Named(winit::keyboard::NamedKey::BrowserBack)
        {
            self.back = true;
            live.window.request_redraw();
        }
        let resp = live.egui.on_window_event(&live.window, &event);
        match event {
            WindowEvent::CloseRequested => el.exit(),
            WindowEvent::Resized(size) => {
                if let (Some((surface, config)), Some(gpu)) =
                    (live.surface.as_mut(), self.gpu.as_ref())
                    && size.width > 0
                    && size.height > 0
                {
                    config.width = size.width;
                    config.height = size.height;
                    surface.configure(&gpu.device, config);
                }
                live.window.request_redraw();
            }
            WindowEvent::RedrawRequested => {
                self.next_repaint = None;
                self.redraw();
                return;
            }
            _ => {}
        }
        if resp.repaint {
            live.window.request_redraw();
        }
    }

    fn about_to_wait(&mut self, el: &ActiveEventLoop) {
        match self.next_repaint {
            Some(at) if at <= Instant::now() => {
                self.next_repaint = None;
                if let Some(l) = &self.live {
                    l.window.request_redraw();
                }
                el.set_control_flow(ControlFlow::Wait);
            }
            Some(at) => el.set_control_flow(ControlFlow::WaitUntil(at)),
            None => el.set_control_flow(ControlFlow::Wait),
        }
    }
}
