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
use gpui::{App, AppContext, Context, Entity, Subscription, SystemNotification, SystemNotificationAction, Window};
use gpui_component::{
    WindowExt,
    button::ButtonVariant,
    input::{InputEvent, InputState, TextareaState},
};
use outweir_client::Target;
use outweir_model::{Incident, Mode, Severity};
use outweir_policy::{Config, suggest};
use outweir_protocol::{Learned, Question};

use crate::{
    kit::count,
    link::{Job, News, Snapshot, Start},
    machines,
    pages::mode_name,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Overview,
    Incidents,
    Connections,
    Rules,
    Machines,
    Settings,
    Home,
}

impl Page {
    pub fn is_workspace(self) -> bool {
        matches!(self, Self::Overview | Self::Incidents | Self::Connections | Self::Rules)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Incidents => "Incidents",
            Self::Connections => "Connections",
            Self::Rules => "Rules",
            Self::Machines => "Machines",
            Self::Settings => "Settings",
            Self::Home => "Home",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionView {
    Waiting,
    Learned,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentFilter {
    All,
    Open,
    Resolved,
}

impl IncidentFilter {
    pub fn includes(self, i: &Incident) -> bool {
        match self {
            Self::All => true,
            Self::Open => !i.resolved,
            Self::Resolved => i.resolved,
        }
    }
}

pub struct Machine {
    pub target: Target,
    pub name: String,
    pub data: Option<Snapshot>,
    /// Why it can't be reached. `data` then holds what was last known.
    pub lost: Option<String>,
    /// It waits for an administrator's password.
    pub locked: bool,
    pub seen: Option<Instant>,
    /// When a change that is being tried goes back.
    pub deadline: Option<Instant>,
    pub busy: bool,
    pub id: usize,
    jobs: Sender<Job>,
    /// Open incidents already announced. None until the first answer.
    known: Option<HashSet<String>>,
    /// Questions already announced.
    asked: HashSet<String>,
}

impl Machine {
    /// Blocked connections waiting for an answer.
    pub fn questions(&self) -> usize {
        self.data.as_ref().map_or(0, |d| d.status.questions.len())
    }
}

/// Marks the tag of a popup that asks something.
const ASK: &str = "ask/";

/// A row of the Connections page: the program, where it ran, and the destination.
pub type Row = (String, String, String);

pub fn row_of(l: &Learned) -> Row {
    (l.program.clone(), l.place.clone(), l.dest.clone())
}

/// Linux desktops read the text of a popup as markup, so a program could name itself into a link.
pub fn literal(mut n: SystemNotification) -> SystemNotification {
    if cfg!(target_os = "linux") {
        n.body = n.body.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").into();
    }
    n
}

/// Every popup goes through here.
fn show(cx: &App, n: SystemNotification) {
    cx.show_system_notification(literal(n));
}

/// A popup that isn't about an incident.
pub fn popup(cx: &App, title: &'static str, body: &'static str) {
    show(
        cx,
        SystemNotification {
            tag: "hello".into(),
            title: title.into(),
            body: body.into(),
            actions: vec![],
        },
    );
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

/// The name a person knows a program by.
pub fn short(program: &str) -> &str {
    let exe = program.split(' ').next().unwrap_or(program);
    exe.rsplit('/').next().unwrap_or(exe)
}

/// Programs choose their own names, so a name must not be able to write its own message in a popup.
fn plain(text: &str) -> String {
    let odd = |c: char| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    let clean: String = text.chars().filter(|c| !odd(*c)).collect();
    if clean.chars().count() > 80 {
        return clean.chars().take(79).chain(['\u{2026}']).collect();
    }
    clean
}

/// One popup for the questions that arrived together. Only a single one can be answered from it.
pub fn popup_for(id: usize, machine: &str, new: &[&Question]) -> Option<SystemNotification> {
    let (first, rest) = new.split_first()?;
    let button = |id: &'static str, label: &'static str| SystemNotificationAction {
        id: id.into(),
        label: label.into(),
    };
    let (title, body, actions) = if rest.is_empty() {
        let who = if first.place.is_empty() {
            first.program.clone()
        } else {
            format!("{} in {}", first.program, first.place)
        };
        let mut buttons = vec![button("refuse", "Keep Blocking")];
        if first.cannot.is_none() {
            buttons.insert(0, button("allow", "Allow"));
        }
        (
            format!("{machine}: {} was blocked", plain(short(&first.program))),
            format!("It wanted to reach {}.\n{}", plain(&first.dest), plain(&who)),
            buttons,
        )
    } else {
        (
            format!("{machine}: {} blocked", count(new.len(), "connection")),
            "Open Outweir to allow them or keep them blocked.".into(),
            vec![],
        )
    };
    Some(SystemNotification {
        tag: format!("{id}/{ASK}{}", if rest.is_empty() { first.id.as_str() } else { "" }).into(),
        title: title.into(),
        body: body.into(),
        actions,
    })
}

/// Critical, and nobody has dealt with it yet.
pub fn is_open(i: &Incident) -> bool {
    i.severity == Severity::Critical && !i.resolved
}

pub struct Outweir {
    pub focus: gpui::FocusHandle,
    pub machines: Vec<Machine>,
    pub current: usize,
    pub page: Page,
    pub workspaces: Vec<crate::workspaces::Workspace>,
    pub pending_editor: Option<String>,
    pub preferences: crate::preferences::Preferences,
    pub settings: crate::settings::SettingsState,
    pub chat: crate::chat::Chat,
    pub workspace_page: Page,
    pub settings_return: Page,
    /// The incident being read.
    pub picked: Option<String>,
    pub connections: ConnectionView,
    pub incident_filter: IncidentFilter,
    pub changing_mode: bool,
    pub adding_machine: bool,
    /// Rows ticked on the Connections page.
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

impl Outweir {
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
        let mut watch = vec![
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
        let preferences = cx.try_global::<crate::preferences::Preferences>().cloned().unwrap_or_default();
        let settings = crate::settings::SettingsState::new(&preferences, window, cx);
        let chat = crate::chat::Chat::new(window, cx);
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        watch.push(cx.observe(&chat.input, |_, _, cx| cx.notify()));
        let mut this = Self {
            focus,
            machines: vec![],
            current: 0,
            page: Page::Home,
            workspaces: vec![],
            pending_editor: None,
            settings,
            chat,
            preferences,
            workspace_page: Page::Overview,
            settings_return: Page::Machines,
            picked: None,
            connections: ConnectionView::Learned,
            incident_filter: IncidentFilter::All,
            changing_mode: false,
            adding_machine: false,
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
            this.adding_machine = true;
        }
        this.discover_local_model(cx);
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
            locked: false,
            seen: None,
            deadline: None,
            busy: false,
            id: self.next,
            known: None,
            asked: HashSet::new(),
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
                        show(
                            cx,
                            SystemNotification {
                                tag: format!("{id}/{}", worst.id).into(),
                                title: title.into(),
                                body: plain(&worst.title).into(),
                                actions: vec![],
                            },
                        );
                    }
                }
                // The window shows the ones that were already waiting when the app opened.
                let new: Vec<&Question> = s.status.questions.iter().filter(|q| !m.asked.contains(&q.id)).collect();
                if m.known.is_some()
                    && let Some(p) = popup_for(id, &m.name, &new)
                {
                    show(cx, p);
                }
                let open: HashSet<String> = s.status.questions.iter().map(|q| q.id.clone()).collect();
                for gone in m.asked.difference(&open) {
                    cx.dismiss_system_notification(&format!("{id}/{ASK}{gone}")).detach();
                }
                m.asked = open;
                m.known = Some(ids);
                m.deadline = s.status.confirm_seconds_left.map(|n| Instant::now() + Duration::from_secs(n));
                (m.locked, m.lost, m.seen, m.data) = (false, None, Some(Instant::now()), Some(*s));
            }
            News::Locked(why) => {
                (m.locked, m.busy, m.data, m.lost, m.deadline) = (true, false, None, why, None);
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
    #[cfg(any(test, target_os = "macos", target_os = "linux"))]
    pub fn headline(&self) -> (usize, String) {
        let open = |m: &Machine| m.data.as_ref().map_or(0, |d| d.incidents.iter().filter(|i| is_open(i)).count());
        let total = self.machines.iter().map(open).sum();
        let locked = self.machines.iter().filter(|m| m.locked).count();
        let lost = self.machines.iter().filter(|m| m.lost.is_some() && !m.locked).count();
        let waiting: usize = self.machines.iter().map(Machine::questions).sum();
        let text = match self.machines.as_slice() {
            [] => "No machines yet".into(),
            _ if total > 0 => format!("{} to look at", count(total, "critical incident")),
            _ if waiting > 0 => format!("{} to answer", count(waiting, "question")),
            _ if lost > 0 => format!("{} can't be reached", count(lost, "machine")),
            _ if locked > 0 => format!("{} locked", count(locked, "machine")),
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
            self.picked = None;
            self.incident_filter = IncidentFilter::Open;
            self.go(Page::Incidents, cx);
        } else if let Some(n) = self
            .machines
            .iter()
            .position(|m| m.questions() > 0)
            .or(self.machines.iter().position(|m| m.lost.is_some()))
        {
            self.choose_machine(n, cx);
            if self.machines[n].questions() > 0 {
                self.go(Page::Connections, cx);
            } else {
                self.go(Page::Overview, cx);
            }
        }
    }

    pub fn machine(&self) -> Option<&Machine> {
        self.machines.get(self.current)
    }

    pub fn data(&self) -> Option<&Snapshot> {
        self.machine()?.data.as_ref()
    }

    pub fn go(&mut self, page: Page, cx: &mut Context<Self>) {
        if !page.is_workspace() {
            self.remember_workspace(cx);
        }
        if page.is_workspace()
            && self.machine().is_some()
            && !self
                .workspaces
                .iter()
                .any(|tab| self.machine().is_some_and(|m| m.id == tab.machine))
        {
            self.choose_machine(self.current, cx);
        }
        if page == Page::Connections && self.page != page {
            self.connections = if self.machine().is_some_and(|m| m.questions() > 0) {
                ConnectionView::Waiting
            } else {
                ConnectionView::Learned
            };
        }
        if page == Page::Settings && self.page != Page::Settings {
            self.settings_return = self.page;
        }
        if page.is_workspace() {
            self.workspace_page = page;
        }
        self.page = page;
        cx.notify();
    }

    /// From a clicked notification, whose tag is `machine/incident`.
    pub fn open_tag(&mut self, tag: &str, cx: &mut Context<Self>) {
        let Some((id, incident)) = tag.split_once('/') else { return };
        let question = incident.starts_with(ASK);
        if let Some(n) = self.machines.iter().position(|m| m.id.to_string() == id) {
            self.choose_machine(n, cx);
            if question {
                self.go(Page::Connections, cx);
                self.connections = ConnectionView::Waiting;
            } else {
                self.open_incident(incident.into(), cx);
            }
        }
    }

    /// From a button on a notification. True when that was all there was to do.
    pub fn press_tag(&mut self, tag: &str, button: &str, cx: &mut Context<Self>) -> bool {
        let Some((id, question)) = tag.split_once('/') else { return false };
        let Some(question) = question.strip_prefix(ASK) else { return false };
        let Some(m) = self.machines.iter_mut().find(|m| m.id.to_string() == id) else {
            return false;
        };
        m.busy = m.jobs.send(Job::Answer(question.into(), button == "allow")).is_ok();
        cx.notify();
        true
    }

    pub fn open_incident(&mut self, id: String, cx: &mut Context<Self>) {
        if !self.page.is_workspace() {
            self.choose_machine(self.current, cx);
        }
        if let Some(i) = self.data().and_then(|d| d.incidents.iter().find(|i| i.id == id))
            && !self.incident_filter.includes(i)
        {
            self.incident_filter = if i.resolved {
                IncidentFilter::Resolved
            } else {
                IncidentFilter::Open
            };
        }
        self.picked = Some(id);
        self.go(Page::Incidents, cx);
    }

    /// The incident being read, or the newest.
    pub fn incident(&self) -> Option<&Incident> {
        let list = &self.data()?.incidents;
        list.iter()
            .filter(|i| self.incident_filter.includes(i))
            .find(|i| Some(&i.id) == self.picked.as_ref())
            .or_else(|| list.iter().find(|i| self.incident_filter.includes(i)))
    }

    pub fn send(&mut self, job: Job, cx: &mut Context<Self>) {
        self.problem = None;
        if let Some(m) = self.machines.get_mut(self.current) {
            m.busy = m.jobs.send(job).is_ok();
        }
        cx.notify();
    }

    /// Opens the system's password window.
    pub fn unlock(&mut self, cx: &mut Context<Self>) {
        if let Some(m) = self.machines.get_mut(self.current) {
            (m.locked, m.lost) = (false, None);
        }
        self.send(Job::Unlock, cx);
    }

    pub fn resolve(&mut self, id: String, resolved: bool, cx: &mut Context<Self>) {
        // Keep the selected incident visible when its resolved state changes.
        self.incident_filter = IncidentFilter::All;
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
            Mode::Enforce | Mode::Ask if new > 0 => (
                format!("Switch to {}?", mode_name(mode)),
                format!(
                    "{} without a rule will be blocked{}. Review them first if you aren't sure. The change undoes itself \
                     in 5 minutes unless you keep it.",
                    count(new, "known destination"),
                    if mode == Mode::Ask { " until you answer" } else { "" }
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
                    popup(cx, "Outweir is watching", "Critical incidents will pop up here.");
                }
                self.host_error = None;
                self.adding_machine = false;
                self.choose_machine(self.machines.len() - 1, cx);
                self.go(Page::Overview, cx);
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
            let id = self.machines[n].id;
            self.workspaces.retain(|tab| tab.machine != id);
            self.machines.remove(n);
            if self.current > n || self.current == self.machines.len() {
                self.current = self.current.saturating_sub(1);
            }
            (self.picked, self.editing) = (None, false);
            self.chosen.clear();
            if self.machines.is_empty() {
                self.adding_machine = true;
                self.go(Page::Machines, cx);
            }
            self.save();
            cx.notify();
        }
    }
}
