//! Draws every page without opening a window. `OUTWEIR_SHOTS=folder` saves the pictures to look at.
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
use outweir_client::Target;
use outweir_model::Mode;
use outweir_protocol::{Learned, Status};
use outweir_sim::Story;

use crate::{
    app::{ConnectionView, IncidentFilter, Outweir, Page, is_open, row_of},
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
                incident: outweir_model::suspect(&story.incidents(age), d).map(|i| i.id.clone()),
                refused: false,
            })
            .collect(),
        config: story.config().into(),
    }
}

struct Stage {
    cx: HeadlessAppContext,
    window: AnyWindowHandle,
    view: Entity<Outweir>,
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
                let v = cx.new(|cx| Outweir::new(targets, silent, window, cx));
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

    fn act<R>(&mut self, f: impl FnOnce(&mut Outweir, &mut Window, &mut gpui::Context<Outweir>) -> R) -> R {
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
        if let Some(dir) = std::env::var_os("OUTWEIR_SHOTS") {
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
                Page::Home,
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
    outweir_policy::Config::parse(&format!("{}\n{rules}", Story::Busy.config())).unwrap();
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
    let open: Vec<&outweir_model::Incident> = list.iter().filter(|i| crate::app::is_open(i)).collect();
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
    let labels = |q: &[&outweir_protocol::Question]| -> Vec<String> {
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
fn machine_tabs_keep_independent_workspaces_and_closing_keeps_monitoring() {
    let mut s = Stage::new(vec![Target::Ssh("web-1".into()), Target::Ssh("web-2".into())], false);
    s.act(|this, _, cx| {
        assert_eq!(this.page, Page::Home);
        this.hear(1, News::Data(Box::new(picture(Story::Busy, 30))), cx);
        this.hear(2, News::Data(Box::new(asking(30))), cx);
        this.choose_machine(0, cx);
        this.go(Page::Rules, cx);
        this.choose_machine(1, cx);
        assert_eq!(this.page, Page::Overview);
        this.go(Page::Connections, cx);
        this.choose_machine(0, cx);
        assert_eq!(this.page, Page::Rules);
        this.choose_machine(1, cx);
        assert_eq!(this.page, Page::Connections);
        assert_eq!(this.workspaces.len(), 2);
    });
    s.shot("opened-machine-tabs");
    s.act(|this, _, cx| {
        this.close_workspace(2, cx);
        assert_eq!(this.machines.len(), 2, "tab close does not forget or disconnect a machine");
        assert_eq!((this.current, this.page), (0, Page::Rules));
        this.open_tag("2/ask/6b23e-0", cx);
        assert_eq!((this.page, this.connections), (Page::Connections, ConnectionView::Waiting));
        assert_eq!(this.workspaces.len(), 2, "notifications reopen closed tabs");
        this.go(Page::Settings, cx);
        assert_eq!(this.settings_return, Page::Connections);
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
            Page::Home,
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
    s.click(980., 334.);
    assert_eq!(asked(), Some(Job::Mode(Mode::Guard)));
}

#[test]
fn appearance_changes_drive_tokens_and_reject_bad_drafts() {
    use crate::{
        preferences::{Family, Scheme},
        settings::Section,
    };
    let mut s = Stage::with(Story::Empty, false);
    s.act(|this, window, cx| {
        this.go(Page::Settings, cx);
        this.settings.section = Section::Typography;
        this.settings.fields["body_size"].update(cx, |field, cx| field.set_value("17", window, cx));
        this.settings.fields["padding"].update(cx, |field, cx| field.set_value("24", window, cx));
        this.settings.fields["light_accent"].update(cx, |field, cx| field.set_value("#9A3FC0", window, cx));
        this.settings.draft.appearance.typography.headings = Family::Serif;
        this.settings.draft.appearance.scheme = Scheme::Light;
        this.apply_preferences(window, cx);
        let t = Tokens::get(cx);
        assert_eq!((t.text, t.pad, t.heading_font), (17., 24., Family::Serif));
        assert!(this.settings.saved);
    });
    s.shot("custom-typography");
    s.act(|this, window, cx| {
        this.settings.fields["body_size"].update(cx, |field, cx| field.set_value("999", window, cx));
        this.apply_preferences(window, cx);
        assert_eq!(Tokens::get(cx).text, 17., "invalid drafts do not replace the active theme");
        assert!(this.settings.error.is_some());
        this.reset_appearance(window, cx);
        assert_eq!(Tokens::get(cx).text, 14.);
    });
}

#[test]
fn chat_preview_is_explicit_and_redacted() {
    let mut s = Stage::with(Story::Busy, false);
    s.act(|this, window, cx| {
        this.go(Page::Home, cx);
        this.preferences.assistant.enabled = true;
        this.preferences.assistant.model = "test-local-model".into();
        this.chat.include_machine = true;
        this.chat
            .input
            .update(cx, |field, cx| field.set_value("Explain /Users/alice/.ssh/id", window, cx));
        this.prepare_chat(window, cx);
        assert!(!this.chat.busy && this.chat.history.is_empty());
        let data = &this.chat.prepared.as_ref().unwrap().prompt.data;
        assert!(!data.contains("alice") && data.contains("someone"));
        assert!(!data.contains("ama@web-1.example.com"));
    });
    s.shot("chat-preview");
}

#[test]
fn every_settings_section_draws() {
    use crate::settings::Section;
    for dark in [false, true] {
        let mut s = Stage::with(Story::Busy, dark);
        for section in [
            Section::Appearance,
            Section::Typography,
            Section::Layout,
            Section::Ai,
            Section::Notifications,
        ] {
            s.act(|this, _, cx| {
                this.go(Page::Settings, cx);
                this.settings.section = section;
            });
            s.shot(&format!("settings-{section:?}").to_lowercase());
        }
        s.act(|this,_,cx| {
            this.go(Page::Home,cx);
            this.chat.history=vec![outweir_ai::Message {role:outweir_ai::Role::User,text:"What is Guard mode?".into()},outweir_ai::Message {role:outweir_ai::Role::Assistant,text:"Guard blocks unknown destinations after a program reads a secret. Connections covered by your rules continue to work.".into()}];
        });
        s.shot("chat-conversation");
    }
}

#[test]
fn provider_profiles_keep_keys_and_models_separate() {
    use crate::preferences::AiProvider;
    let mut s = Stage::with(Story::Empty, false);
    s.act(|this, window, cx| {
        this.select_provider(AiProvider::Openai, window, cx);
        this.settings.fields["ai_model"].update(cx, |field, cx| field.set_value("my-openai-model", window, cx));
        this.settings.fields["ai_key_file"].update(cx, |field, cx| field.set_value("/private/openai-key", window, cx));
        this.select_provider(AiProvider::Google, window, cx);
        assert_eq!(this.settings.value("ai_key_file", cx), "");
        assert_eq!(this.settings.value("ai_model", cx), "");
        this.settings.fields["ai_model"].update(cx, |field, cx| field.set_value("my-google-model", window, cx));
        this.select_provider(AiProvider::Openai, window, cx);
        assert_eq!(this.settings.value("ai_model", cx), "my-openai-model");
        assert_eq!(this.settings.value("ai_key_file", cx), "/private/openai-key");
    });
}

#[test]
fn tab_keyboard_navigation_and_rule_drafts_survive_switching() {
    let mut s = Stage::new(vec![Target::Ssh("web-1".into()), Target::Ssh("web-2".into())], false);
    s.act(|this, _, cx| {
        this.hear(1, News::Data(Box::new(picture(Story::Busy, 30))), cx);
        this.hear(2, News::Data(Box::new(picture(Story::Empty, 30))), cx);
        this.choose_machine(0, cx);
    });
    s.act(|this, window, cx| {
        this.go(Page::Rules, cx);
        this.edit_rules(window, cx);
        this.editor.update(cx, |field, cx| field.set_value("mode = \"learn\"", window, cx));
        this.choose_machine(1, cx);
    });
    s.act(|this, _, cx| this.choose_machine(0, cx));
    s.act(|this, _, cx| {
        assert!(this.editing);
        assert_eq!(this.editor.read(cx).value().as_str(), "mode = \"learn\"");
        this.cycle_workspace(1, cx);
        assert_eq!(this.current, 1);
        this.cycle_workspace(1, cx);
        assert_eq!(this.page, Page::Home);
        this.cycle_workspace(-1, cx);
        assert_eq!(this.current, 1);
    });
}

#[test]
fn navigation_shortcuts_work_from_the_home_composer() {
    let mut s = Stage::with(Story::Empty, false);
    s.act(|this, _, cx| this.go(Page::Home, cx));
    s.shot("shortcut-home");
    s.cx.update_window(s.window, |_, window, cx| {
        let key = if cfg!(target_os = "macos") { "cmd-2" } else { "ctrl-2" };
        window.dispatch_keystroke(gpui::Keystroke::parse(key).unwrap(), cx);
    })
    .unwrap();
    s.cx.run_until_parked();
    assert_eq!(s.act(|this, _, _| this.page), Page::Machines);
    s.act(|this, window, cx| {
        this.go(Page::Home, cx);
        this.chat.input.update(cx, |input, cx| input.focus(window, cx));
    });
    s.shot("shortcut-composer");
    s.cx.update_window(s.window, |_, window, cx| {
        let key = if cfg!(target_os = "macos") { "cmd-2" } else { "ctrl-2" };
        window.dispatch_keystroke(gpui::Keystroke::parse(key).unwrap(), cx);
    })
    .unwrap();
    s.cx.run_until_parked();
    assert_eq!(s.act(|this, _, _| this.page), Page::Machines);
}

#[test]
fn model_dropdown_uses_catalog_choices_and_invalidates_a_changed_endpoint() {
    use crate::settings::Section;
    let mut s = Stage::with(Story::Empty, false);
    s.act(|this, window, cx| {
        this.go(Page::Settings, cx);
        this.settings.section = Section::Ai;
        this.settings.draft.assistant.enabled = true;
        this.set_model_choices(vec!["local-alpha".into(), "local-beta".into()], window, cx);
        assert!(this.settings.candidate(cx).is_err(), "a model must be selected");
        this.settings.draft.assistant.enabled = false;
        this.settings.models.select.update(cx, |state, cx| {
            state.set_selected_value(&"local-beta".into(), window, cx);
            state.focus(window, cx);
        });
    });
    s.click(400., 628.);
    s.shot("settings-model-dropdown-open");
    s.cx.update_window(s.window, |_, window, cx| {
        window.dispatch_keystroke(gpui::Keystroke::parse("enter").unwrap(), cx);
    })
    .unwrap();
    s.cx.run_until_parked();
    s.act(|this, window, cx| {
        this.settings.draft.assistant.enabled = true;
        assert_eq!(this.settings.value("ai_model", cx), "local-beta");
        assert!(this.settings.candidate(cx).is_ok());
        this.settings.models.select.update(cx, |state, cx| {
            state.set_selected_value(&"local-beta".into(), window, cx);
        });
    });
    s.shot("settings-model-dropdown");
    s.act(|this, window, cx| {
        this.settings.fields["ai_url"].update(cx, |field, cx| field.set_value("http://127.0.0.1:1234/v1", window, cx));
        assert!(
            this.settings.candidate(cx).is_err(),
            "load the catalog again after changing endpoint"
        );
        this.set_model_choices(vec!["other-model".into()], window, cx);
        assert_eq!(this.settings.value("ai_model", cx), "", "unavailable models are cleared");
    });
}
