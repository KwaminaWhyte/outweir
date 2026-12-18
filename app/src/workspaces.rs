//! Open machine workspaces. Closing a tab never stops an agent or removes a machine.
use crate::app::{ConnectionView, IncidentFilter, Outweir, Page, Row};
use gpui::{Context, Window};
use gpui_component::WindowExt;
use std::collections::HashSet;

pub struct Workspace {
    pub machine: usize,
    pub page: Page,
    pub picked: Option<String>,
    pub connections: ConnectionView,
    pub filter: IncidentFilter,
    pub chosen: HashSet<Row>,
    pub editing: bool,
    pub draft: String,
}
impl Outweir {
    pub fn remember_workspace(&mut self, cx: &Context<Self>) {
        if !self.page.is_workspace() {
            return;
        }
        let Some(id) = self.machine().map(|m| m.id) else {
            return;
        };
        if let Some(tab) = self.workspaces.iter_mut().find(|tab| tab.machine == id) {
            tab.page = self.page;
            tab.picked = self.picked.clone();
            tab.connections = self.connections;
            tab.filter = self.incident_filter;
            tab.chosen = self.chosen.clone();
            tab.editing = self.editing;
            tab.draft = self
                .pending_editor
                .clone()
                .unwrap_or_else(|| self.editor.read(cx).value().to_string());
        }
    }
    pub fn choose_machine(&mut self, n: usize, cx: &mut Context<Self>) {
        let Some(id) = self.machines.get(n).map(|m| m.id) else {
            return;
        };
        if self.page.is_workspace() && self.current == n {
            return;
        }
        self.remember_workspace(cx);
        self.current = n;
        self.changing_mode = false;
        if !self.workspaces.iter().any(|tab| tab.machine == id) {
            self.workspaces.push(Workspace {
                machine: id,
                page: Page::Overview,
                picked: None,
                connections: if self.machines[n].questions() > 0 {
                    ConnectionView::Waiting
                } else {
                    ConnectionView::Learned
                },
                filter: IncidentFilter::All,
                chosen: HashSet::new(),
                editing: false,
                draft: String::new(),
            });
        }
        if let Some(tab) = self.workspaces.iter().find(|tab| tab.machine == id) {
            self.page = tab.page;
            self.workspace_page = tab.page;
            self.picked = tab.picked.clone();
            self.connections = tab.connections;
            self.incident_filter = tab.filter;
            self.chosen = tab.chosen.clone();
            self.editing = tab.editing;
            self.pending_editor = Some(tab.draft.clone());
        }
        cx.notify();
    }
    pub fn cycle_workspace(&mut self, delta: isize, cx: &mut Context<Self>) {
        let current = if self.page.is_workspace() {
            self.machine()
                .and_then(|m| self.workspaces.iter().position(|t| t.machine == m.id))
                .map_or(0, |i| i + 1)
        } else {
            0
        };
        let index = (current as isize + delta).rem_euclid(self.workspaces.len() as isize + 1) as usize;
        if index == 0 {
            self.go(Page::Home, cx);
        } else if let Some(id) = self.workspaces.get(index - 1).map(|t| t.machine)
            && let Some(n) = self.machines.iter().position(|m| m.id == id)
        {
            self.choose_machine(n, cx);
        }
    }
    pub fn request_close_workspace(&mut self, id: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.remember_workspace(cx);
        let draft = self.workspaces.iter().find(|t| t.machine == id).filter(|t| t.editing);
        let changed = draft.is_some_and(|t| {
            self.machines
                .iter()
                .find(|m| m.id == id)
                .and_then(|m| m.data.as_ref())
                .is_some_and(|d| t.draft != d.config)
        });
        if !changed {
            return self.close_workspace(id, cx);
        }
        let this = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |dialog, _, _| {
            let this = this.clone();
            dialog
                .confirm()
                .title("Close this workspace?")
                .description("Your rule draft has not been applied. Closing this tab discards the draft. Monitoring continues.")
                .ok_text("Close tab")
                .on_ok(move |_, _, cx| {
                    let _ = this.update(cx, |this, cx| this.close_workspace(id, cx));
                    true
                })
        });
    }

    pub fn close_workspace(&mut self, id: usize, cx: &mut Context<Self>) {
        let active = self.page.is_workspace() && self.machine().is_some_and(|m| m.id == id);
        self.workspaces.retain(|tab| tab.machine != id);
        if active {
            // Do not recreate the tab while saving the current workspace.
            self.page = Page::Home;
            let next = self.workspaces.last().map(|tab| tab.machine);
            if let Some(n) = next.and_then(|id| self.machines.iter().position(|m| m.id == id)) {
                self.choose_machine(n, cx);
            }
        }
        cx.notify();
    }
}
