//! The window: which machine and page are shown, and what the buttons do.
use std::{
    collections::HashSet,
    sync::mpsc::Sender,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use futures::{
    StreamExt,
    channel::mpsc::{UnboundedSender, unbounded},
};
use gpui::{App, AppContext, Context, Entity, Subscription, SystemNotification, Window};
use gpui_component::{
    WindowExt,
    button::ButtonVariant,
    input::{InputEvent, InputState, TextareaState},
};
use sluice_client::Target;
use sluice_model::{Incident, Mode, Severity};
use sluice_policy::{Config, suggest};
use sluice_protocol::Learned;

use crate::{
    kit::count,
    link::{Job, News, Snapshot, Start},
    machines,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Overview,
    Incidents,
    Review,
    Rules,
    Machines,
}

impl Page {
    pub fn name(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Incidents => "Incidents",
            Self::Review => "Review",
            Self::Rules => "Rules",
            Self::Machines => "Machines",
        }
    }
}

pub struct Machine {
    pub target: Target,
    pub name: String,
    pub data: Option<Snapshot>,
    /// Why it can't be reached. `data` then holds what was last known.
    pub lost: Option<String>,
    pub seen: Option<Instant>,
    /// When a change that is being tried goes back.
    pub deadline: Option<Instant>,
    pub busy: bool,
    id: usize,
    jobs: Sender<Job>,
    /// Open incidents already announced. None until the first answer.
    known: Option<HashSet<String>>,
}

/// A row of the Review page: the program, where it ran, and the destination.
pub type Row = (String, String, String);

pub fn row_of(l: &Learned) -> Row {
    (l.program.clone(), l.place.clone(), l.dest.clone())
}

/// A popup that isn't about an incident.
pub fn popup(cx: &App, title: &'static str, body: &'static str) {
    cx.show_system_notification(SystemNotification {
        tag: "hello".into(),
        title: title.into(),
        body: body.into(),
        actions: vec![],
    });
}

/// One popup for everything that arrived together, about the worst of it. Several popups would
/// cover each other.
pub fn announce<'a>(machine: &str, new: &[&'a Incident]) -> Option<(&'a Incident, String)> {
    // Newest first, so the newest wins a tie.
    let worst = new.iter().rev().max_by_key(|i| i.exposure)?;
    let what = match (new.len(), worst.exposure) {
        (1, Some(_)) => worst.result().into(),
        (1, None) => "critical".into(),
        (n, _) => count(n, "critical incident"),
    };
    Some((worst, format!("{machine}: {what}")))
}

/// Critical, and nobody has dealt with it yet.
pub fn is_open(i: &Incident) -> bool {
    i.severity == Severity::Critical && !i.resolved
}

pub struct Sluice {
    pub machines: Vec<Machine>,
    pub current: usize,
    pub page: Page,
    /// The incident being read.
    pub picked: Option<String>,
    /// The mode under the pointer, so its meaning can be read before choosing it.
    pub pointed: Option<Mode>,
    /// Rows ticked on the Review page.
    pub chosen: HashSet<Row>,
    pub host: Entity<InputState>,
    pub host_error: Option<String>,
    pub hosts: Vec<String>,
    pub editor: Entity<TextareaState>,
    pub editing: bool,
    /// What went wrong, shown until dismissed.
    pub problem: Option<String>,
    out: UnboundedSender<(usize, News)>,
    next: usize,
    start: Start,
    _watch: Vec<Subscription>,
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Sluice {
    pub fn new(targets: Vec<Target>, start: Start, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let (out, mut news) = unbounded();
        cx.spawn(async move |this, cx| {
            while let Some((id, n)) = news.next().await {
                if this.update(cx, |this, cx| this.hear(id, n, cx)).is_err() {
                    break;
                }
            }
        })
        .detach();
        // Keeps the countdown moving between answers.
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let tick = this.update(cx, |this, cx| {
                    if this.machine().is_some_and(|m| m.deadline.is_some()) {
                        cx.notify();
                    }
                });
                if tick.is_err() {
                    break;
                }
            }
        })
        .detach();
        let host = cx.new(|cx| InputState::new(window, cx).placeholder("ama@web-1.example.com"));
        let editor = cx.new(|cx| TextareaState::new(window, cx));
        let watch = vec![
            cx.subscribe_in(&host, window, |this, _, event, window, cx| match event {
                InputEvent::PressEnter { .. } => this.add_typed(window, cx),
                InputEvent::Change => {
                    this.host_error = None;
                    cx.notify();
                }
                _ => {}
            }),
            // Checks the rules as they are typed.
            cx.observe(&editor, |_, _, cx| cx.notify()),
        ];
        let mut this = Self {
            machines: vec![],
            current: 0,
            page: Page::Overview,
            picked: None,
            pointed: None,
            chosen: HashSet::new(),
            host,
            host_error: None,
            hosts: machines::suggestions(&targets),
            editor,
            editing: false,
            problem: None,
            out,
            next: 0,
            start,
            _watch: watch,
        };
        for t in targets {
            this.connect(t);
        }
        if this.machines.is_empty() {
            this.page = Page::Machines;
        }
        this
    }

    fn connect(&mut self, target: Target) {
        self.next += 1;
        self.machines.push(Machine {
            name: machines::name(&target),
            jobs: (self.start)(self.next, target.clone(), self.out.clone()),
            target,
            data: None,
            lost: None,
            seen: None,
            deadline: None,
            busy: false,
            id: self.next,
            known: None,
        });
    }

    pub fn hear(&mut self, id: usize, news: News, cx: &mut Context<Self>) {
        let Some(m) = self.machines.iter_mut().find(|m| m.id == id) else {
            return;
        };
        match news {
            News::Data(s) => {
                let ids: HashSet<String> = s.incidents.iter().filter(|i| !i.resolved).map(|i| i.id.clone()).collect();
                // Old incidents are not news when the app opens.
                if let Some(known) = &m.known {
                    let new: Vec<&Incident> = s.incidents.iter().filter(|i| is_open(i) && !known.contains(&i.id)).collect();
                    if let Some((worst, title)) = announce(&m.name, &new) {
                        cx.show_system_notification(SystemNotification {
                            tag: format!("{id}/{}", worst.id).into(),
                            title: title.into(),
                            body: worst.title.clone().into(),
                            actions: vec![],
                        });
                    }
                }
                m.known = Some(ids);
                m.deadline = s.status.confirm_seconds_left.map(|n| Instant::now() + Duration::from_secs(n));
                (m.lost, m.seen, m.data) = (None, Some(Instant::now()), Some(*s));
            }
            News::Lost(why) => {
                m.lost = Some(why);
                m.busy = false;
            }
            News::Did(result) => {
                m.busy = false;
                if let Err(e) = result {
                    self.problem = Some(e);
                }
            }
        }
        cx.notify();
    }

    /// The number of critical incidents on every machine, and one line about how things are.
    pub fn headline(&self) -> (usize, String) {
        let open = |m: &Machine| m.data.as_ref().map_or(0, |d| d.incidents.iter().filter(|i| is_open(i)).count());
        let total = self.machines.iter().map(open).sum();
        let lost = self.machines.iter().filter(|m| m.lost.is_some()).count();
        let text = match self.machines.as_slice() {
            [] => "No machines yet".into(),
            _ if total > 0 => format!("{} to look at", count(total, "critical incident")),
            _ if lost > 0 => format!("{} can't be reached", count(lost, "machine")),
            all if all.iter().any(|m| m.data.is_none()) => "Connecting".into(),
            all => format!("{}, nothing critical", count(all.len(), "machine")),
        };
        (total, text)
    }

    /// Opens the first machine with a critical incident, or one that can't be reached.
    pub fn go_to_trouble(&mut self, cx: &mut Context<Self>) {
        let open = |m: &Machine| m.data.as_ref().is_some_and(|d| d.incidents.iter().any(is_open));
        if let Some(n) = self.machines.iter().position(open) {
            self.choose_machine(n, cx);
            self.go(Page::Incidents, cx);
        } else if let Some(n) = self.machines.iter().position(|m| m.lost.is_some()) {
            self.choose_machine(n, cx);
        }
    }

    pub fn machine(&self) -> Option<&Machine> {
        self.machines.get(self.current)
    }

    pub fn data(&self) -> Option<&Snapshot> {
        self.machine()?.data.as_ref()
    }

    pub fn go(&mut self, page: Page, cx: &mut Context<Self>) {
        self.page = page;
        cx.notify();
    }

    pub fn choose_machine(&mut self, n: usize, cx: &mut Context<Self>) {
        if n != self.current {
            self.current = n;
            self.picked = None;
            self.editing = false;
            self.chosen.clear();
        }
        self.go(Page::Overview, cx);
    }

    /// From a clicked notification, whose tag is `machine/incident`.
    pub fn open_tag(&mut self, tag: &str, cx: &mut Context<Self>) {
        let Some((id, incident)) = tag.split_once('/') else { return };
        if let Some(n) = self.machines.iter().position(|m| m.id.to_string() == id) {
            self.choose_machine(n, cx);
            self.open_incident(incident.into(), cx);
        }
    }

    pub fn open_incident(&mut self, id: String, cx: &mut Context<Self>) {
        self.picked = Some(id);
        self.go(Page::Incidents, cx);
    }

    /// The incident being read, or the newest.
    pub fn incident(&self) -> Option<&Incident> {
        let list = &self.data()?.incidents;
        list.iter().find(|i| Some(&i.id) == self.picked.as_ref()).or(list.first())
    }

    pub fn send(&mut self, job: Job, cx: &mut Context<Self>) {
        self.problem = None;
        if let Some(m) = self.machines.get_mut(self.current) {
            m.busy = m.jobs.send(job).is_ok();
        }
        cx.notify();
    }

    pub fn resolve(&mut self, id: String, resolved: bool, cx: &mut Context<Self>) {
        // Stay on it, though the list is about to change order.
        self.picked = Some(id.clone());
        self.send(Job::Resolve(id, resolved), cx);
    }

    /// Asks first when the change can cut something off.
    pub fn set_mode(&mut self, mode: Mode, window: &mut Window, cx: &mut Context<Self>) {
        let Some(m) = self.machine() else { return };
        let new = m.data.as_ref().map_or(0, |d| d.learned.len());
        let (head, text, ok) = match mode {
            Mode::Isolate => (
                format!("Isolate {}?", m.name),
                "Every connection without a rule is cut now, including open ones. SSH stays reachable, unless you changed the management ports. This stays on until you choose another mode."
                    .to_string(),
                "Isolate now",
            ),
            Mode::Enforce if new > 0 => (
                "Switch to Enforce?".to_string(),
                format!(
                    "{} without a rule will be blocked. Review them first if you aren't sure. The change undoes itself \
                     in 5 minutes unless you keep it.",
                    count(new, "known destination")
                ),
                "Switch",
            ),
            _ => return self.send(Job::Mode(mode), cx),
        };
        let this = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |dialog, _, _| {
            let this = this.clone();
            dialog
                .confirm()
                .title(head.clone())
                .description(text.clone())
                .ok_text(ok)
                .ok_variant(if mode == Mode::Isolate {
                    ButtonVariant::Danger
                } else {
                    ButtonVariant::Primary
                })
                .on_ok(move |_, _, cx| {
                    let _ = this.update(cx, |this, cx| this.send(Job::Mode(mode), cx));
                    true
                })
        });
    }

    /// Writes a rule for every ticked row that can have one.
    pub fn allow_chosen(&mut self, cx: &mut Context<Self>) {
        let rules: Vec<String> = self
            .chosen
            .iter()
            .filter(|(_, _, dest)| self.data().is_some_and(|d| d.theft(dest).is_none()))
            .filter_map(|(program, place, dest)| suggest(program, place, dest).filter(|s| s.off.is_none()))
            .map(|s| s.text())
            .collect();
        self.chosen.clear();
        if !rules.is_empty() {
            self.send(Job::Add(rules.join("\n")), cx);
        }
    }

    pub fn edit_rules(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(text) = self.data().map(|d| d.config.clone()) else {
            return;
        };
        self.editor.update(cx, |e, cx| e.set_value(text, window, cx));
        self.editing = true;
        cx.notify();
    }

    /// What is wrong with the text being edited.
    pub fn edit_error(&self, cx: &Context<Self>) -> Option<String> {
        Config::parse(&self.editor.read(cx).value()).err().map(|e| format!("{e:#}"))
    }

    pub fn apply_edit(&mut self, cx: &mut Context<Self>) {
        let text = self.editor.read(cx).value().to_string();
        self.editing = false;
        self.send(Job::Apply(text), cx);
    }

    fn save(&mut self) {
        let targets: Vec<Target> = self.machines.iter().map(|m| m.target.clone()).collect();
        if let Err(e) = machines::save(&targets) {
            self.problem = Some(format!("The list of machines wasn't saved: {e:#}"));
        }
        self.hosts = machines::suggestions(&targets);
    }

    pub fn add_typed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let typed = self.host.read(cx).value().to_string();
        if self.add(&typed, cx) {
            self.host.update(cx, |h, cx| h.set_value("", window, cx));
        }
    }

    pub fn add(&mut self, host: &str, cx: &mut Context<Self>) -> bool {
        let known: Vec<Target> = self.machines.iter().map(|m| m.target.clone()).collect();
        cx.notify();
        match machines::check(host, &known) {
            Ok(host) => {
                self.connect(Target::Ssh(host));
                // macOS asks for permission at the first popup, and that must not cost a real alert.
                if known.is_empty() {
                    popup(cx, "Sluice is watching", "Critical incidents will pop up here.");
                }
                self.host_error = None;
                self.save();
                true
            }
            Err(e) => {
                self.host_error = Some(e.to_string());
                false
            }
        }
    }

    /// Only forgets it here. The server stays protected.
    pub fn forget(&mut self, n: usize, cx: &mut Context<Self>) {
        if n < self.machines.len() {
            self.machines.remove(n);
            if self.current > n || self.current == self.machines.len() {
                self.current = self.current.saturating_sub(1);
            }
            (self.picked, self.editing) = (None, false);
            self.chosen.clear();
            self.save();
            cx.notify();
        }
    }
}
