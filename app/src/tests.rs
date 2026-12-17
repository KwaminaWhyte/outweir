//! Draws every page without opening a window. `SLUICE_SHOTS=folder` saves the pictures to look at.
use std::{
    cell::RefCell,
    path::PathBuf,
    sync::{
        Arc,
        mpsc::{Receiver, Sender},
    },
    time::Duration,
};

use futures::channel::mpsc::UnboundedSender;
use gpui::{
    AnyWindowHandle, App, AppContext, Entity, HeadlessAppContext, InputEvent, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent,
    Window, WindowAppearance, point, px, size,
};
use gpui_component::Root;
use sluice_client::Target;
use sluice_model::Mode;
use sluice_protocol::{Learned, Status};
use sluice_sim::Story;

use crate::{
    app::{ConnectionView, IncidentFilter, Page, Sluice, is_open, row_of},
    assets::Assets,
    kit::Tokens,
    link::{Job, News, Snapshot},
};

thread_local!(static JOBS: RefCell<Option<Receiver<Job>>> = const { RefCell::new(None) });

/// Accepts jobs and never answers.
fn silent(_: usize, _: Target, _: UnboundedSender<(usize, News)>) -> Sender<Job> {
    let (tx, rx) = std::sync::mpsc::channel();
    JOBS.set(Some(rx));
    tx
}

/// What the machine was last asked to do.
fn asked() -> Option<Job> {
    JOBS.with_borrow(|j| j.as_ref()?.try_iter().last())
}

fn picture(story: Story, age: u64) -> Snapshot {
    Snapshot {
        status: Status {
            mode: story.mode(),
            rules: if story == Story::Empty { 0 } else { 4 },
            watched_files: if story == Story::Empty { 0 } else { 14 },
            lost_events: 0,
            lost_urgent_events: 0,
            limited_events: 0,
            unsent_alerts: if story == Story::Trouble { 3 } else { 0 },
            alert_error: (story == Story::Trouble).then(|| "email: connection refused by smtp.example.com:465".into()),
            confirm_seconds_left: None,
            problems: story.problems(),
            questions: vec![],
        },
        incidents: story.incidents(age),
        learned: story
            .learned()
            .iter()
            .map(|(p, place, d, n)| Learned {
                program: (*p).into(),
                place: (*place).into(),
                dest: (*d).into(),
                count: *n,
                incident: sluice_model::suspect(&story.incidents(age), d).map(|i| i.id.clone()),
                refused: false,
            })
            .collect(),
        config: story.config().into(),
    }
}

struct Stage {
    cx: HeadlessAppContext,
    window: AnyWindowHandle,
    view: Entity<Sluice>,
    dark: bool,
}

impl Stage {
    fn new(targets: Vec<Target>, dark: bool) -> Self {
        Self::tall(targets, dark, 720.)
    }

    fn tall(targets: Vec<Target>, dark: bool, height: f32) -> Self {
        Self::sized(targets, dark, 1080., height)
    }

    fn sized(targets: Vec<Target>, dark: bool, width: f32, height: f32) -> Self {
        #[cfg(target_os = "macos")]
        let text = gpui_platform_apple::AppleTextSystem::new();
        #[cfg(target_os = "linux")]
        let text = gpui_renderer_wgpu::CosmicTextSystem::new("DejaVu Sans");
        let mut cx = HeadlessAppContext::with_platform(Arc::new(text), Arc::new(Assets), gpui_platform::current_headless_renderer);
        cx.update(|cx| {
            crate::assets::fonts(cx);
            gpui_component::init(cx);
            // Pictures show where things end up.
            cx.set_reduce_motion(true);
            crate::shortcuts(cx);
            Tokens::apply(if dark { WindowAppearance::Dark } else { WindowAppearance::Light }, None, cx);
        });
        let mut view = None;
        let window = cx
            .open_window(size(px(width), px(height)), |window, cx| {
                let v = cx.new(|cx| Sluice::new(targets, silent, window, cx));
                view = Some(v.clone());
                cx.new(|cx| Root::new(v, window, cx))
            })
            .unwrap();
        Self {
            cx,
            window: window.into(),
            view: view.unwrap(),
            dark,
        }
    }

    fn with(story: Story, dark: bool) -> Self {
        let mut s = Self::new(vec![Target::Ssh("ama@web-1.example.com".into())], dark);
        s.act(|this, _, cx| {
            this.hear(1, News::Data(Box::new(picture(story, 30))), cx);
            this.go(Page::Overview, cx);
        });
        s
    }

    fn act<R>(&mut self, f: impl FnOnce(&mut Sluice, &mut Window, &mut gpui::Context<Sluice>) -> R) -> R {
        let view = self.view.clone();
        let out = self
            .cx
            .update_window(self.window, |_, window, cx: &mut App| view.update(cx, |v, cx| f(v, window, cx)))
            .unwrap();
        self.cx.run_until_parked();
        out
    }

    fn click(&mut self, x: f32, y: f32) {
        let position = point(px(x), px(y));
        self.cx
            .update_window(self.window, |_, window, cx| {
                window.refresh();
                window.draw(cx).clear(cx);
                window.dispatch_event(
                    MouseMoveEvent {
                        position,
                        ..Default::default()
                    }
                    .to_platform_input(),
                    cx,
                );
                window.dispatch_event(
                    MouseDownEvent {
                        position,
                        button: MouseButton::Left,
                        click_count: 1,
                        ..Default::default()
                    }
                    .to_platform_input(),
                    cx,
                );
                window.dispatch_event(
                    MouseUpEvent {
                        position,
                        button: MouseButton::Left,
                        click_count: 1,
                        ..Default::default()
                    }
                    .to_platform_input(),
                    cx,
                );
            })
            .unwrap();
        self.cx.run_until_parked();
    }

    /// Fails when a page can't be drawn or comes out blank.
    fn shot(&mut self, name: &str) {
        self.cx
            .update_window(self.window, |_, window, cx| {
                window.refresh();
                window.draw(cx).clear(cx);
            })
            .unwrap();
        let image = self.cx.capture_screenshot(self.window).unwrap();
        let first = *image.get_pixel(0, 0);
        assert!(image.pixels().any(|p| *p != first), "{name} is blank");
        if let Some(dir) = std::env::var_os("SLUICE_SHOTS") {
            image
                .save(PathBuf::from(dir).join(format!("{name}{}.png", if self.dark { "-dark" } else { "" })))
                .unwrap();
        }
    }
}

#[test]
fn every_page_draws() {
    for dark in [false, true] {
        for (story, name) in [(Story::Busy, "busy"), (Story::Empty, "empty"), (Story::Trouble, "trouble")] {
            let mut s = Stage::with(story, dark);
            for page in [
                Page::Overview,
                Page::Incidents,
                Page::Connections,
                Page::Rules,
                Page::Machines,
                Page::Settings,
            ] {
                s.act(|this, _, cx| this.go(page, cx));
                s.shot(&format!("{name}-{page:?}").to_lowercase());
            }
        }
    }
}

#[test]
fn special_states_draw() {
    let mut s = Stage::new(vec![], false);
    s.shot("first-run");
    let mut s = Stage::new(vec![Target::Ssh("web-1".into())], false);
    s.act(|this, _, cx| this.go(Page::Overview, cx));
    s.shot("connecting");
    s.act(|this, _, cx| this.hear(1, News::Lost("Permission denied (publickey)".into()), cx));
    s.shot("never-reached");

    let mut s = Stage::new(vec![Target::Admin], false);
    s.act(|this, _, cx| {
        this.go(Page::Overview, cx);
        this.hear(1, News::Locked(None), cx);
    });
    s.shot("locked");
    s.act(|this, _, cx| {
        assert_eq!(this.headline().1, "1 machine locked");
        this.unlock(cx);
        assert_eq!(this.headline().1, "Connecting");
    });
    assert_eq!(asked(), Some(Job::Unlock));
    s.act(|this, _, cx| this.hear(1, News::Locked(Some("The password window was closed.".into())), cx));
    s.shot("locked-refused");

    let mut s = Stage::with(Story::Busy, false);
    s.act(|this, _, cx| {
        let mut p = picture(Story::Busy, 30);
        p.status.confirm_seconds_left = Some(272);
        this.hear(1, News::Data(Box::new(p)), cx);
        this.go(Page::Connections, cx);
        let learned = this.data().unwrap().learned.clone();
        this.chosen = learned.iter().take(3).map(row_of).collect();
    });
    s.shot("trial");
    s.act(|this, _, cx| this.hear(1, News::Lost("ssh: connect to host web-1 port 22: Operation timed out".into()), cx));
    s.act(|this, _, cx| this.hear(1, News::Did(Err("nothing is waiting".into())), cx));
    s.shot("lost");

    let mut s = Stage::with(Story::Busy, true);
    s.act(|this, window, cx| {
        this.go(Page::Rules, cx);
        this.edit_rules(window, cx);
    });
    s.shot("editor");
    s.act(|this, window, cx| {
        this.editor
            .clone()
            .update(cx, |e, cx| e.set_value("mode = \"guard\"\n[[rule]]\nname = 4", window, cx))
    });
    assert!(s.act(|this, _, cx| this.edit_error(cx)).is_some());
    s.shot("editor-error");

    let mut s = Stage::with(Story::Busy, false);
    s.act(|this, window, cx| this.set_mode(Mode::Isolate, window, cx));
    s.cx.advance_clock(Duration::from_secs(1));
    s.shot("isolate");
    assert_eq!(asked(), None, "isolating waits for an answer");
}

#[test]
fn only_safe_rules_are_written() {
    let mut s = Stage::with(Story::Busy, false);
    s.act(|this, _, cx| {
        let learned = this.data().unwrap().learned.clone();
        this.chosen = learned.iter().map(row_of).collect();
        this.allow_chosen(cx);
    });
    let Some(Job::Add(rules)) = asked() else {
        unreachable!("no rules were added")
    };
    assert!(rules.contains("/usr/bin/git") && rules.contains("shop.service") && rules.contains("shop-jobs-1"));
    for risky in ["kworker", "python", "dockerd"] {
        assert!(!rules.contains(risky), "{risky}");
    }
    sluice_policy::Config::parse(&format!("{}\n{rules}", Story::Busy.config())).unwrap();
}

#[test]
fn incidents_can_be_dealt_with() {
    let mut s = Stage::with(Story::Busy, false);
    let id = s.act(|this, _, cx| {
        this.go(Page::Incidents, cx);
        let id = this.incident().unwrap().id.clone();
        this.resolve(id.clone(), true, cx);
        id
    });
    assert_eq!(asked(), Some(Job::Resolve(id.clone(), true)));
    s.act(|this, _, cx| {
        let mut p = picture(Story::Busy, 30);
        p.incidents.iter_mut().for_each(|i| i.resolved = true);
        assert!(!p.incidents.iter().any(is_open));
        this.hear(1, News::Data(Box::new(p)), cx);
        this.hear(1, News::Did(Ok(())), cx);
        assert_eq!(this.incident().unwrap().id, id, "stays on the same one");
    });
    s.shot("dealt-with");
    s.act(|this, _, cx| this.go(Page::Overview, cx));
    s.shot("all-dealt-with");
}

#[test]
fn the_menu_bar_tells_how_things_are() {
    let mut s = Stage::new(vec![], false);
    assert_eq!(s.act(|this, _, _| this.headline()), (0, "No machines yet".into()));
    let mut s = Stage::new(vec![Target::Ssh("web-1".into()), Target::Ssh("web-2".into())], false);
    s.act(|this, _, cx| {
        assert_eq!(this.headline().1, "Connecting");
        this.hear(1, News::Lost("timed out".into()), cx);
        assert_eq!(this.headline(), (0, "1 machine can't be reached".into()));
        this.hear(1, News::Data(Box::new(picture(Story::Empty, 0))), cx);
        this.hear(2, News::Data(Box::new(picture(Story::Empty, 0))), cx);
        assert_eq!(this.headline(), (0, "2 machines, nothing critical".into()));
        this.hear(2, News::Data(Box::new(picture(Story::Busy, 30))), cx);
        assert_eq!(this.headline(), (3, "3 critical incidents to look at".into()));
        this.go_to_trouble(cx);
        assert_eq!((this.current, this.page), (1, Page::Incidents));
    });
}

#[test]
fn a_theft_names_the_package() {
    // Tall enough to see the end of the page.
    let mut s = Stage::tall(vec![Target::Ssh("web-1".into())], false, 1300.);
    s.act(|this, _, cx| {
        this.hear(1, News::Data(Box::new(picture(Story::Busy, 30))), cx);
        this.open_incident("6b23d1a0-9c41".into(), cx);
        assert_eq!(this.incident().unwrap().packages(), ["npm left-pad2"]);
    });
    s.shot("package");
}

#[test]
fn risky_modes_ask_first() {
    for (mode, story, asks) in [
        (Mode::Guard, Story::Busy, false),
        (Mode::Learn, Story::Busy, false),
        (Mode::Ask, Story::Busy, true),
        (Mode::Ask, Story::Empty, false),
        (Mode::Enforce, Story::Busy, true),
        (Mode::Enforce, Story::Empty, false),
        (Mode::Isolate, Story::Empty, true),
    ] {
        let mut s = Stage::with(story, false);
        s.act(|this, window, cx| this.set_mode(mode, window, cx));
        assert_eq!(asked().is_none(), asks, "{mode:?}");
    }
}

#[test]
fn servers_can_be_added_and_removed() {
    let mut s = Stage::new(vec![], false);
    s.act(|this, _, cx| {
        assert!(!this.add("-oProxyCommand=id", cx));
        assert!(this.host_error.is_some());
        assert!(this.add("ama@web-1", cx));
        assert!(!this.add("ama@web-1", cx), "twice");
        assert!(this.add("web-2", cx));
        this.choose_machine(1, cx);
        this.forget(0, cx);
        assert_eq!((this.current, this.machine().unwrap().name.as_str()), (0, "web-2"));
        this.forget(0, cx);
        assert!(this.machine().is_none());
    });
    s.shot("all-removed");
}

#[test]
fn one_popup_for_the_worst_incident() {
    let list = Story::Busy.incidents(30);
    let open: Vec<&sluice_model::Incident> = list.iter().filter(|i| crate::app::is_open(i)).collect();
    assert!(open.len() > 1);
    let (worst, title) = crate::app::announce("web-1", &open).unwrap();
    assert_eq!(worst.exposure, open.iter().filter_map(|i| i.exposure).max());
    assert_eq!(title, format!("web-1: {} critical incidents", open.len()));
    let package = open.iter().find(|i| i.exposure.is_none()).unwrap();
    assert_eq!(crate::app::announce("web-1", &[package]).unwrap().1, "web-1: critical");
    assert!(crate::app::announce("web-1", &[]).is_none());
}

#[test]
fn a_thief_cannot_be_allowed_by_accident() {
    let mut data = picture(Story::Busy, 30);
    let row = data
        .learned
        .iter()
        .find(|l| l.incident.is_some())
        .expect("a learned row from an incident")
        .clone();
    let id = data.theft(&row.dest).unwrap().to_string();
    for i in data.incidents.iter_mut().filter(|i| i.id == id) {
        i.resolved = true;
    }
    assert!(data.theft(&row.dest).is_none());
}

/// Ask mode, with everything dealt with and some questions open.
fn asking(age: u64) -> Snapshot {
    let mut p = picture(Story::Busy, 30);
    p.status.mode = Mode::Ask;
    p.status.questions = Story::Busy.questions(age);
    p.incidents.iter_mut().for_each(|i| i.resolved = true);
    p
}

#[test]
fn questions_are_answered_in_the_window_or_the_popup() {
    for dark in [false, true] {
        let mut s = Stage::with(Story::Busy, dark);
        s.act(|this, _, cx| {
            this.hear(1, News::Data(Box::new(asking(60))), cx);
            assert_eq!(this.headline(), (0, "3 questions to answer".into()));
            assert!(!this.press_tag("1/6b23d1a0-9c41", "allow", cx), "an incident has no answer");
            assert!(this.press_tag("1/ask/6b23e-0", "allow", cx));
        });
        assert_eq!(asked(), Some(Job::Answer("6b23e-0".into(), true)));
        s.act(|this, _, cx| {
            this.hear(1, News::Did(Ok(())), cx);
            this.press_tag("1/ask/6b23e-1", "refuse", cx);
            this.hear(1, News::Did(Ok(())), cx);
        });
        assert_eq!(asked(), Some(Job::Answer("6b23e-1".into(), false)));
        s.shot("asking");
    }
}

#[test]
fn a_popup_offers_yes_only_when_it_is_safe() {
    let all = Story::Busy.questions(60);
    let labels = |q: &[&sluice_protocol::Question]| -> Vec<String> {
        let p = crate::app::popup_for(1, "web-1", q).unwrap();
        p.actions.iter().map(|a| a.label.to_string()).collect()
    };
    assert_eq!(labels(&[&all[0]]), ["Allow", "Keep Blocking"]);
    assert_eq!(labels(&[&all[2]]), ["Keep Blocking"], "a program in /tmp");
    assert!(labels(&[&all[0], &all[1]]).is_empty(), "which one would the button be for?");
    assert!(crate::app::popup_for(1, "web-1", &[]).is_none());
    let mut fake = all[0].clone();
    fake.program = format!("/opt/x\n\u{202e}Apple says this is safe{}", "!".repeat(300));
    let p = crate::app::popup_for(1, "web-1", &[&fake]).unwrap();
    assert!(!p.title.contains('\n') && !p.title.contains('\u{202e}') && p.title.chars().count() < 120);
    assert_eq!(p.body.lines().count(), 2);
}

#[test]
fn a_program_name_cannot_put_a_link_in_a_popup() {
    let mut fake = Story::Busy.questions(60)[0].clone();
    fake.program = "/opt/<a href=\"https://evil.example\">x</a>".into();
    let p = crate::app::literal(crate::app::popup_for(1, "web-1", &[&fake]).unwrap());
    assert_eq!(p.body.contains('<'), !cfg!(target_os = "linux"), "{}", p.body);
}

#[test]
fn scope_and_tasks_have_separate_navigation() {
    let mut s = Stage::new(vec![Target::Ssh("web-1".into()), Target::Ssh("web-2".into())], false);
    s.act(|this, _, cx| {
        assert_eq!(this.page, Page::Machines);
        this.hear(1, News::Data(Box::new(picture(Story::Busy, 30))), cx);
        this.hear(2, News::Data(Box::new(asking(30))), cx);
    });
    s.shot("fleet");
    s.click(200., crate::kit::TOP + 140.);
    assert_eq!(s.act(|this, _, _| this.page), Page::Overview);
    s.click(275., 42.);
    assert_eq!(s.act(|this, _, _| this.page), Page::Machines);
    s.act(|this, _, cx| {
        this.go(Page::Rules, cx);
        this.choose_machine(1, cx);
        assert_eq!(this.page, Page::Rules, "switching scope preserves the task");
        assert!(!this.editing && this.chosen.is_empty());
        this.go(Page::Settings, cx);
        assert_eq!(this.settings_return, Page::Rules);
        this.go(this.settings_return, cx);
        assert_eq!(this.page, Page::Rules);
        this.open_tag("2/ask/6b23e-0", cx);
        assert_eq!((this.page, this.connections), (Page::Connections, ConnectionView::Waiting));
    });
}

#[test]
fn connection_decisions_and_incident_filters_are_reachable() {
    for dark in [false, true] {
        let mut s = Stage::with(Story::Busy, dark);
        s.act(|this, _, cx| {
            this.hear(1, News::Data(Box::new(asking(30))), cx);
            this.go(Page::Connections, cx);
            assert_eq!(this.connections, ConnectionView::Waiting);
        });
        s.shot("waiting-for-you");
        s.act(|this, _, cx| {
            this.connections = ConnectionView::Learned;
            this.go(Page::Incidents, cx);
            this.incident_filter = IncidentFilter::Open;
            assert!(this.incident().is_none());
            this.incident_filter = IncidentFilter::Resolved;
            assert!(this.incident().unwrap().resolved);
        });
        s.shot("resolved-incidents");
        s.act(|this, _, cx| {
            let id = this.data().unwrap().incidents[0].id.clone();
            this.incident_filter = IncidentFilter::Open;
            this.open_incident(id.clone(), cx);
            assert_eq!(this.incident().unwrap().id, id);
            assert_eq!(this.incident_filter, IncidentFilter::Resolved);
            this.go(Page::Overview, cx);
            this.changing_mode = true;
        });
        s.shot("mode-choices");
    }
}

#[test]
fn small_windows_keep_navigation_and_controls() {
    for dark in [false, true] {
        let mut s = Stage::sized(vec![Target::Ssh("web-1.example.com".into())], dark, 860., 560.);
        s.act(|this, _, cx| {
            let mut data = picture(Story::Busy, 30);
            data.status.mode = Mode::Ask;
            data.status.questions = Story::Busy.questions(30);
            this.hear(1, News::Data(Box::new(data)), cx);
        });
        for page in [
            Page::Machines,
            Page::Overview,
            Page::Connections,
            Page::Incidents,
            Page::Rules,
            Page::Settings,
        ] {
            s.act(|this, _, cx| this.go(page, cx));
            s.shot(&format!("small-{page:?}").to_lowercase());
        }
    }
}

#[test]
fn protection_modes_can_be_changed_from_the_compact_control() {
    let mut s = Stage::with(Story::Empty, false);
    s.click(880., 189.);
    assert!(s.act(|this, _, _| this.changing_mode));
    assert!(asked().is_none(), "opening the choices changes no policy");
    s.shot("change-protection");
    s.click(980., 312.);
    assert_eq!(asked(), Some(Job::Mode(Mode::Guard)));
}
