// Copyright (c) 2023 -      bosonnetwork.io
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

#![allow(missing_docs)]

use std::{
    io::{
        self,
        Write,
    },
    sync::{
        mpsc,
        Arc,
    },
    thread,
    time::Duration,
};
use boson::{
    core::logger,
    Id,
    messaging::{
        channel::Channel,
        ChannelListener,
        Client,
        ConnectionListener,
        Contact,
        ContactListener,
        FriendRequestListener,
        Message,
        MessageListener,
        Options as MessagingOptions,
        OptionsBuilder as MessagingOptionsBuilder,
        Result,
        SessionInfo,
        SessionListener,
    },
};
use clap::Parser;
use rustyline::{
    error::ReadlineError,
    DefaultEditor,
    ExternalPrinter,
};

mod cmds;
#[derive(Parser, Debug)]
#[command(name = "chat", version = "1.0", about = "Photon chat")]
struct Options {
    #[arg(short = 'c', long = "config", value_name = "FILE")]
    config: String,
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("chat: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let options = Options::parse();
    let mut editor = DefaultEditor::new().map_err(io::Error::other)?;
    let external_printer = editor.create_external_printer().ok();
    let output = ConsoleOutput::spawn(external_printer);

    let output_for_cmds = output.clone();
    cmds::set_result_output(move |text| {
        if text.is_empty() {
            output_for_cmds.println(String::new());
        } else {
            output_for_cmds.println(text);
        }
    });

    let chat_options = load_chat_options(&options, &output)?;
    let client = create_client(chat_options, &output);

    client.start().await?;

    let mut cli = build_cli();
    cmds::print_result("Welcome to the messaging shell. Type 'help' or 'exit'.".to_string());

    loop {
        match editor.readline("photon> ") {
            Ok(line) => {
                if !line.trim().is_empty() {
                    let _ = editor.add_history_entry(line.as_str());
                }
                let args = parse_command_line(&line);
                if args.is_empty() {
                    continue;
                }
                if matches!(args[0].as_str(), "exit" | "quit") {
                    break;
                }
                if args[0] == "help" {
                    let mut buf = Vec::new();
                    if let Some(name) = args.get(1) {
                        match cli.find_subcommand_mut(name) {
                            Some(command) => command.write_long_help(&mut buf)?,
                            _ => cli.write_long_help(&mut buf)?,
                        }
                    } else {
                        cli.write_long_help(&mut buf)?;
                    }
                    let s = String::from_utf8_lossy(&buf);
                    cmds::print_result(s.to_string());
                    continue;
                }
                match cli.clone().try_get_matches_from(args) {
                    Ok(matches) if matches.subcommand_name() == Some("clear") => {
                        output.flush();
                        editor.clear_screen().map_err(io::Error::other)?;
                    }
                    Ok(matches) => cmds::execute_command(matches, &client).await,
                    Err(error) => cmds::print_result(error.to_string()),
                }
            }
            Err(ReadlineError::Interrupted | ReadlineError::Eof) => break,
            Err(error) => {
                cmds::print_result(format!("Input error: {error}"));
                break;
            }
        }
    }
    drop(editor);
    client.stop().await?;
    output.flush();
    Ok(())
}

fn build_cli() -> clap::Command {
    cmds::build_cli().subcommand(
        clap::Command::new("clear")
            .about("Clear the terminal screen and redraw the prompt"),
    )
}

fn create_client(
    options: MessagingOptions,
    output: &ConsoleOutput,
) -> Arc<Client> {
    #[allow(clippy::arc_with_non_send_sync)]
    let client = Arc::new(Client::new(options));
    let log_output = output.clone();
    logger::set_console_output_handler(move |line| {
        for l in line.lines() {
            log_output.println(l.trim_start_matches([' ', '\t', '\r']));
        }
    });
    client
}

fn load_chat_options(options: &Options, output: &ConsoleOutput) -> Result<MessagingOptions> {
    MessagingOptionsBuilder::load(&options.config)?
        .with_connection_listener(PhotonConnectionListener::new(output.clone()))
        .with_message_listener(PhotonMessageListener::new(output.clone()))
        .with_channel_listener(PhotonChannelListener::new(output.clone()))
        .with_contact_listener(PhotonContactListener::new(output.clone()))
        .with_session_listener(PhotonSessionListener::new(output.clone()))
        .with_friend_request_listener(PhotonFriendRequestListener::new(output.clone()))
        .build()
}

enum OutputEvent {
    Line(String),
    Flush(mpsc::SyncSender<()>),
}

#[derive(Clone)]
struct ConsoleOutput {
    sender: mpsc::SyncSender<OutputEvent>,
}

impl ConsoleOutput {
    fn spawn<P>(mut printer: Option<P>) -> Self
    where
        P: ExternalPrinter + Send + 'static,
    {
        // Decouple callers from rustyline's capacity-1 ExternalPrinter channel
        // so background listeners and log bursts never stall waiting on the TTY.
        let (sender, receiver) = mpsc::sync_channel::<OutputEvent>(4_096);
        thread::spawn(move || {
            for event in receiver {
                match event {
                    OutputEvent::Line(mut line) => {
                        line.push('\n');
                        let printed = printer
                            .as_mut()
                            .is_some_and(|printer| printer.print(line.clone()).is_ok());
                        if !printed {
                            let mut stderr = io::stderr().lock();
                            let _ = stderr.write_all(line.as_bytes());
                            let _ = stderr.flush();
                        }
                    }
                    OutputEvent::Flush(done) => {
                        let _ = done.send(());
                    }
                }
            }
        });
        Self { sender }
    }

    fn println(&self, line: impl Into<String>) {
        let text = line.into();
        if text.is_empty() {
            let _ = self.sender.try_send(OutputEvent::Line(String::new()));
            return;
        }
        for l in text.lines() {
            let _ = self.sender.try_send(OutputEvent::Line(l.to_string()));
        }
    }

    fn flush(&self) {
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        if self.sender.try_send(OutputEvent::Flush(done_tx)).is_ok() {
            let _ = done_rx.recv_timeout(Duration::from_millis(50));
        }
    }
}

struct PhotonConnectionListener {
    output: ConsoleOutput,
}

impl PhotonConnectionListener {
    fn new(output: ConsoleOutput) -> Self {
        Self { output }
    }
}

impl ConnectionListener for PhotonConnectionListener {
    fn on_connecting(&self) {
        self.output.println("Connecting to messaging service...");
    }

    fn on_connected(&self) {
        self.output.println("Connected to messaging service");
    }

    fn on_ready(&self) {
        self.output.println("Messaging service is ready");
    }

    fn on_disconnected(&self) {
        self.output.println("Disconnected from messaging service");
    }
}

struct PhotonMessageListener {
    output: ConsoleOutput,
}

impl PhotonMessageListener {
    fn new(output: ConsoleOutput) -> Self {
        Self { output }
    }
}

impl MessageListener for PhotonMessageListener {
    fn on_message(&self, message: &Message) {
        let from = message.from().map(ToString::to_string).unwrap_or_else(|| "unknown".into());
        let content = message
            .payload_as_content()
            .and_then(|content| content.as_text().ok())
            .unwrap_or_else(|| "<binary message>".to_string());
        self.output.println(format!("Message from {from}: {content}"));
    }

    fn on_sent(&self, message: &Message) {
        self.output
            .println(format!("Sent message {}", message.id()));
    }
}

fn parse_command_line(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;
    for character in line.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            continue;
        }
        if character == '\\' {
            escaped = true;
            continue;
        }
        if let Some(delimiter) = quote {
            if character == delimiter {
                quote = None;
            } else {
                current.push(character);
            }
        } else if character == '"' || character == '\'' {
            quote = Some(character);
        } else if character.is_whitespace() {
            if !current.is_empty() {
                args.push(std::mem::take(&mut current));
            }
        } else {
            current.push(character);
        }
    }
    if escaped {
        current.push('\\');
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

struct PhotonContactListener {
    output: ConsoleOutput,
}

impl PhotonContactListener {
    fn new(output: ConsoleOutput) -> Self {
        Self { output }
    }
}

impl ContactListener for PhotonContactListener {
    fn on_contact_added(&self, contact: &Contact) {
        self.output
            .println(format!("Contact added: {}", contact.id()));
    }

    fn on_contacts_updated(&self, contacts: &[Contact]) {
        self.output
            .println(format!("Updated {} contact(s)", contacts.len()));
    }

    fn on_contacts_removed(&self, contact_ids: &[Id]) {
        self.output
            .println(format!("Removed {} contact(s)", contact_ids.len()));
    }

    fn on_contacts_cleared(&self) {
        self.output.println("Contacts cleared");
    }
}

struct PhotonChannelListener {
    output: ConsoleOutput,
}

impl PhotonChannelListener {
    fn new(output: ConsoleOutput) -> Self {
        Self { output }
    }
}

impl ChannelListener for PhotonChannelListener {
    fn on_channel_created(&self, channel: &Channel) {
        self.output.println(format!("Channel created: {}", channel.id()));
    }

    fn on_channel_deleted(&self, channel: &Channel) {
        self.output
            .println(format!("Channel deleted: {}", channel.id()));
    }

    fn on_joined_channel(&self, channel: &Channel) {
        self.output
            .println(format!("Joined channel: {}", channel.id()));
    }

    fn on_left_channel(&self, channel: &Channel) {
        self.output
            .println(format!("Left channel: {}", channel.id()));
    }
}

struct PhotonSessionListener {
    output: ConsoleOutput,
}

impl PhotonSessionListener {
    fn new(output: ConsoleOutput) -> Self {
        Self { output }
    }
}

impl SessionListener for PhotonSessionListener {
    fn on_new_session(&self, session: &SessionInfo) {
        self.output
            .println(format!("New device session: {}", session.device_id()));
    }
}

struct PhotonFriendRequestListener {
    output: ConsoleOutput,
}

impl PhotonFriendRequestListener {
    fn new(output: ConsoleOutput) -> Self {
        Self { output }
    }
}

impl FriendRequestListener for PhotonFriendRequestListener {
    fn on_friend_request(&self, user_id: &Id, hello: Option<&str>) {
        self.output.println(format!(
            "Friend request from {}: {}",
            user_id,
            hello.unwrap_or("<no greeting>")
        ));
    }

    fn on_friend_request_accepted(&self, user_id: &Id) {
        self.output
            .println(format!("Friend request accepted by {user_id}"));
    }
}
