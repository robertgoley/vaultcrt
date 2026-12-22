//! Confirmation prompt shown before the whole VaultCRT application closes.
//!
//! Every way of closing the application (the window close button / OS close request,
//! `File -> Quit`, and egui's built-in `Ctrl+Q` / `Cmd+Q` quit shortcut) ends up as an
//! egui [`egui::ViewportEvent::Close`] on the root viewport. eframe closes the root
//! viewport after that frame unless the app answers with
//! [`egui::ViewportCommand::CancelClose`]. [`CloseConfirmState::on_close_requested`]
//! decides whether to cancel and show the modal prompt; once the user confirms, the
//! next close request is allowed through.

use eframe::egui::{self, RichText};

/// Tracks whether the close-confirmation prompt is showing and whether the user has
/// already confirmed closing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CloseConfirmState {
    prompt_open: bool,
    confirmed: bool,
    connected_sessions: usize,
    dont_ask_again: bool,
}

/// What the application should do about a close request this frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseRequestAction {
    /// Let the application close.
    Allow,
    /// Send `ViewportCommand::CancelClose`; the prompt is (now) showing.
    Prompt,
}

/// The user's choice in the prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClosePromptChoice {
    /// Close VaultCRT.
    Confirm,
    /// Keep VaultCRT open.
    Cancel,
}

impl CloseConfirmState {
    /// Called when the root viewport reports a close request.
    ///
    /// The close is allowed when confirmation is disabled in Global Settings or when the
    /// user already confirmed the prompt; otherwise it is cancelled and the prompt opens.
    pub fn on_close_requested(
        &mut self,
        confirm_enabled: bool,
        connected_sessions: usize,
    ) -> CloseRequestAction {
        if !confirm_enabled || self.confirmed {
            self.prompt_open = false;
            return CloseRequestAction::Allow;
        }
        if !self.prompt_open {
            self.prompt_open = true;
            self.dont_ask_again = false;
            self.connected_sessions = connected_sessions;
        }
        CloseRequestAction::Prompt
    }

    /// Records the user's confirmation; the caller then sends `ViewportCommand::Close`.
    /// Returns `true` when the user ticked "Don't ask again", meaning the caller should
    /// disable confirmation in the saved preferences.
    pub fn confirm(&mut self) -> bool {
        let disable_future_prompts = self.dont_ask_again;
        self.prompt_open = false;
        self.confirmed = true;
        self.dont_ask_again = false;
        disable_future_prompts
    }

    /// Dismisses the prompt and keeps the application open.
    pub fn cancel(&mut self) {
        self.prompt_open = false;
        self.dont_ask_again = false;
    }

    pub fn is_prompt_open(&self) -> bool {
        self.prompt_open
    }

    pub fn connected_sessions(&self) -> usize {
        self.connected_sessions
    }

    pub fn dont_ask_again_mut(&mut self) -> &mut bool {
        &mut self.dont_ask_again
    }
}

/// Text describing how many sessions are still connected.
pub fn connected_sessions_message(connected: usize) -> String {
    match connected {
        0 => "No sessions are currently connected.".to_string(),
        1 => "1 session is still connected and will be disconnected.".to_string(),
        n => format!("{n} sessions are still connected and will be disconnected."),
    }
}

/// Draws the modal "Close VaultCRT?" prompt. Returns the user's choice, if any.
/// `Enter` confirms and `Escape` (or clicking the backdrop) cancels.
pub fn show_close_confirm_modal(
    ctx: &egui::Context,
    state: &mut CloseConfirmState,
) -> Option<ClosePromptChoice> {
    let mut choice = None;
    let resp = egui::Modal::new(egui::Id::NULL.with("close_app_confirm")).show(ctx, |ui| {
        ui.set_width(360.0);
        ui.heading("Close VaultCRT?");
        ui.label(connected_sessions_message(state.connected_sessions()));
        ui.label("Are you sure you want to exit?");
        ui.add_space(4.0);
        ui.checkbox(state.dont_ask_again_mut(), "Don't ask again")
            .on_hover_text(
                "Turn off this confirmation. You can turn it back on in Options -> Global Settings.",
            );
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let close = ui.button("Close");
            // Give the confirming button keyboard focus when the prompt opens.
            if ui.memory(|m| m.focused().is_none()) {
                close.request_focus();
            }
            if close.clicked() {
                choice = Some(ClosePromptChoice::Confirm);
            }
            if ui.button("Cancel").clicked() {
                choice = Some(ClosePromptChoice::Cancel);
            }
            ui.label(RichText::new("Enter = Close, Esc = Cancel").small().weak());
        });
    });
    if choice.is_none() {
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter)) {
            choice = Some(ClosePromptChoice::Confirm);
        } else if resp.should_close() {
            // Escape (consumed by the modal when topmost) or a backdrop click.
            choice = Some(ClosePromptChoice::Cancel);
        }
    }
    choice
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_request_prompts_when_confirmation_enabled() {
        let mut state = CloseConfirmState::default();
        assert!(!state.is_prompt_open());
        assert_eq!(
            state.on_close_requested(true, 2),
            CloseRequestAction::Prompt
        );
        assert!(state.is_prompt_open());
        assert_eq!(state.connected_sessions(), 2);
    }

    #[test]
    fn close_request_allowed_when_confirmation_disabled() {
        let mut state = CloseConfirmState::default();
        assert_eq!(
            state.on_close_requested(false, 3),
            CloseRequestAction::Allow
        );
        assert!(!state.is_prompt_open());
    }

    #[test]
    fn repeated_close_request_while_prompting_keeps_prompt_and_checkbox() {
        let mut state = CloseConfirmState::default();
        state.on_close_requested(true, 1);
        *state.dont_ask_again_mut() = true;
        assert_eq!(
            state.on_close_requested(true, 5),
            CloseRequestAction::Prompt
        );
        assert!(state.is_prompt_open());
        assert_eq!(state.connected_sessions(), 1);
        assert!(state.confirm(), "checkbox choice must be preserved");
    }

    #[test]
    fn cancel_closes_prompt_and_next_request_prompts_again() {
        let mut state = CloseConfirmState::default();
        state.on_close_requested(true, 1);
        *state.dont_ask_again_mut() = true;
        state.cancel();
        assert!(!state.is_prompt_open());
        assert_eq!(
            state.on_close_requested(true, 0),
            CloseRequestAction::Prompt
        );
        assert!(
            !state.confirm(),
            "cancelling must discard the Don't ask again tick"
        );
    }

    #[test]
    fn confirm_allows_the_following_close_request() {
        let mut state = CloseConfirmState::default();
        state.on_close_requested(true, 1);
        assert!(!state.confirm());
        assert!(!state.is_prompt_open());
        // The ViewportCommand::Close sent after confirming comes back as a close request.
        assert_eq!(state.on_close_requested(true, 1), CloseRequestAction::Allow);
    }

    #[test]
    fn connected_sessions_message_pluralizes() {
        assert_eq!(
            connected_sessions_message(0),
            "No sessions are currently connected."
        );
        assert_eq!(
            connected_sessions_message(1),
            "1 session is still connected and will be disconnected."
        );
        assert_eq!(
            connected_sessions_message(4),
            "4 sessions are still connected and will be disconnected."
        );
    }

    fn raw_input(events: Vec<egui::Event>, close: bool) -> egui::RawInput {
        let mut input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(800.0, 600.0),
            )),
            events,
            ..Default::default()
        };
        if close {
            input
                .viewports
                .entry(egui::ViewportId::ROOT)
                .or_default()
                .events
                .push(egui::ViewportEvent::Close);
        }
        input
    }

    fn key(key: egui::Key) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    /// Runs frames of the prompt and collects the choices it reports.
    fn run_prompt(
        ctx: &egui::Context,
        state: &mut CloseConfirmState,
        inputs: Vec<egui::RawInput>,
    ) -> Vec<ClosePromptChoice> {
        let mut choices = Vec::new();
        for input in inputs {
            let mut out = ctx.run_ui(input, |ui| {
                if let Some(c) = show_close_confirm_modal(ui.ctx(), state) {
                    choices.push(c);
                }
            });
            out.textures_delta.clear();
        }
        choices
    }

    #[test]
    fn modal_enter_confirms_and_escape_cancels() {
        for (k, expected) in [
            (egui::Key::Enter, ClosePromptChoice::Confirm),
            (egui::Key::Escape, ClosePromptChoice::Cancel),
        ] {
            let ctx = egui::Context::default();
            let mut state = CloseConfirmState::default();
            state.on_close_requested(true, 1);
            // Two warm-up frames so the modal is laid out and focus is settled.
            let mut choices = run_prompt(
                &ctx,
                &mut state,
                vec![raw_input(vec![], false), raw_input(vec![], false)],
            );
            choices.extend(run_prompt(
                &ctx,
                &mut state,
                vec![raw_input(vec![key(k)], false)],
            ));
            assert_eq!(choices, vec![expected], "key {k:?}");
        }
    }
}
