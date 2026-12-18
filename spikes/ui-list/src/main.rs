//! M0 spike: a live list of 10,000 connections in GPUI, with a built-in benchmark.
//! `OUTWEIR_BENCH=1` scrolls for five seconds, prints the numbers and quits.
mod tokens;

use std::{
    cell::RefCell,
    rc::Rc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use gpui::{
    App, Bounds, Context, Div, FontWeight, ScrollStrategy, SharedString, TitlebarOptions, UniformListScrollHandle, Window, WindowBounds,
    WindowOptions, div, prelude::*, px, size, uniform_list,
};
use tokens::{PAD, ROW, SMALL, TEXT, TITLE, Tokens};

const PROGRAMS: [(&str, &str); 6] = [
    ("Safari", "www.apple.com"),
    ("git", "github.com"),
    ("node postinstall.js", "203.0.113.40"),
    ("Slack", "slack.com"),
    ("cargo", "static.crates.io"),
    ("postgres", "db.internal"),
];

struct Row {
    time: SharedString,
    program: SharedString,
    dest: SharedString,
    sent: SharedString,
    blocked: bool,
}

fn row(i: usize) -> Row {
    let (program, host) = PROGRAMS[(i * 7 + i / 5) % PROGRAMS.len()];
    let s = 9 * 3600 + i / 4;
    let blocked = host.starts_with("203.");
    Row {
        time: format!("{:02}:{:02}:{:02}", s / 3600 % 24, s / 60 % 60, s % 60).into(),
        program: program.into(),
        dest: format!("{host}:{}", if host == "db.internal" { 5432 } else { 443 }).into(),
        sent: if blocked {
            "0 B".into()
        } else {
            format!("{}.{} KB", i * 13 % 90 + 1, i % 10).into()
        },
        blocked,
    }
}

struct Activity {
    rows: Vec<Row>,
    shown: Vec<usize>,
    only_blocked: bool,
    scroll: UniformListScrollHandle,
}

impl Activity {
    fn push(&mut self, n: usize) {
        for _ in 0..n {
            let r = row(self.rows.len());
            if r.blocked || !self.only_blocked {
                self.shown.push(self.rows.len());
            }
            self.rows.push(r);
        }
    }

    fn filter(&mut self, only_blocked: bool) {
        self.only_blocked = only_blocked;
        self.shown = (0..self.rows.len()).filter(|i| self.rows[*i].blocked || !only_blocked).collect();
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
    }

    fn tab(&self, label: &'static str, value: bool, t: Tokens, cx: &mut Context<Self>) -> impl IntoElement {
        let on = self.only_blocked == value;
        div()
            .id(label)
            .px_3()
            .py_1()
            .rounded_md()
            .cursor_pointer()
            .text_color(if on { t.accent } else { t.mute })
            .when(on, |d| d.bg(t.soft).font_weight(FontWeight::SEMIBOLD))
            .child(label)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.filter(value);
                cx.notify();
            }))
    }
}

/// Four shared columns, so the header and the rows always line up.
fn columns(
    time: impl IntoElement,
    program: impl IntoElement,
    dest: impl IntoElement,
    sent: impl IntoElement,
    state: impl IntoElement,
) -> Div {
    div()
        .flex()
        .items_center()
        .w_full()
        .px(px(PAD))
        .child(div().w(px(84.)).flex_none().child(time))
        .child(div().flex_1().min_w_0().truncate().child(program))
        .child(div().flex_1().min_w_0().truncate().child(dest))
        .child(div().w(px(80.)).flex_none().flex().justify_end().child(sent))
        .child(div().w(px(96.)).flex_none().flex().justify_end().child(state))
}

impl Render for Activity {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = Tokens::of(window.appearance());
        let blocked = self.rows.iter().filter(|r| r.blocked).count();
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(t.canvas)
            .text_color(t.ink)
            .text_size(px(TEXT))
            .child(
                div()
                    .flex()
                    .items_end()
                    .justify_between()
                    .px(px(PAD))
                    .py_4()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(div().text_size(px(TITLE)).font_weight(FontWeight::SEMIBOLD).child("Activity"))
                            .child(
                                div()
                                    .text_color(t.mute)
                                    .child(format!("{} connections, {blocked} blocked", self.rows.len())),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_1()
                            .child(self.tab("All", false, t, cx))
                            .child(self.tab("Blocked", true, t, cx)),
                    ),
            )
            .child(
                columns("Time", "Program", "Destination", "Sent", "Result")
                    .h(px(28.))
                    .flex_none()
                    .text_size(px(SMALL))
                    .text_color(t.mute)
                    .border_b_1()
                    .border_color(t.line),
            )
            .child(
                uniform_list(
                    "connections",
                    self.shown.len(),
                    cx.processor(move |this, range: std::ops::Range<usize>, _, _| {
                        range
                            .filter_map(|i| this.rows.get(*this.shown.get(i)?).map(|r| (i, r)))
                            .map(|(i, r)| {
                                let state = if r.blocked {
                                    div().px_2().rounded_sm().bg(t.bad_soft).text_color(t.bad).child("Blocked")
                                } else {
                                    div().text_color(t.mute).child("Allowed")
                                };
                                columns(
                                    div().text_color(t.mute).child(r.time.clone()),
                                    r.program.clone(),
                                    r.dest.clone(),
                                    r.sent.clone(),
                                    state,
                                )
                                .id(i)
                                .h(px(ROW))
                                .bg(t.panel)
                                .border_b_1()
                                .border_color(t.line)
                                .hover(|s| s.bg(t.soft))
                            })
                            .collect::<Vec<_>>()
                    }),
                )
                .track_scroll(&self.scroll)
                .flex_1(),
            )
    }
}

/// Scrolls a little every frame and records the gap between frames.
fn bench(frames: Rc<RefCell<Vec<f64>>>, last: Instant, start: Instant, view: gpui::Entity<Activity>, window: &mut Window) {
    window.on_next_frame(move |window, cx| {
        let now = Instant::now();
        frames.borrow_mut().push(now.duration_since(last).as_secs_f64() * 1000.);
        if start.elapsed() > Duration::from_secs(5) {
            let mut f = frames.borrow_mut();
            f.sort_by(f64::total_cmp);
            let at = |q: f64| f[((f.len() - 1) as f64 * q) as usize];
            println!(
                "frames={} p50={:.1}ms p99={:.1}ms max={:.1}ms rows={}",
                f.len(),
                at(0.5),
                at(0.99),
                at(1.),
                view.read(cx).rows.len()
            );
            if std::env::var_os("OUTWEIR_HOLD").is_none() {
                cx.quit();
            }
            return;
        }
        let i = frames.borrow().len() * 3;
        view.update(cx, |v, cx| {
            v.scroll.scroll_to_item(i % v.shown.len().max(1), ScrollStrategy::Top);
            cx.notify();
        });
        bench(frames.clone(), now, start, view.clone(), window);
    });
}

fn main() {
    let launched = std::env::var("OUTWEIR_T0").ok().and_then(|v| v.parse::<f64>().ok());
    gpui_platform::application().run(move |cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(920.), px(620.)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some("Outweir".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        cx.open_window(options, move |window, cx| {
            let view = cx.new(|cx: &mut Context<Activity>| {
                cx.spawn(async move |this, cx| {
                    loop {
                        cx.background_executor().timer(Duration::from_millis(100)).await;
                        if this
                            .update(cx, |v, cx| {
                                v.push(10);
                                cx.notify();
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                })
                .detach();
                let mut v = Activity {
                    rows: vec![],
                    shown: vec![],
                    only_blocked: false,
                    scroll: UniformListScrollHandle::new(),
                };
                v.push(10_000);
                v
            });
            let probe = view.clone();
            window.on_next_frame(move |window, _| {
                if let (Some(t0), Ok(now)) = (launched, SystemTime::now().duration_since(UNIX_EPOCH)) {
                    println!("first_frame={:.0}ms", now.as_secs_f64() * 1000. - t0);
                }
                if std::env::var_os("OUTWEIR_BENCH").is_some() {
                    bench(Rc::default(), Instant::now(), Instant::now(), probe, window);
                }
            });
            view
        })
        .detach_and_log_err(cx);
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit()
            }
        })
        .detach();
        cx.activate(true);
    });
}
