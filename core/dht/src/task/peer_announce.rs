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

use crate::{
    dht::DHT,
    msg::msg::{self, Body},
    rpc::RpcCall,
    task::{CandidateNode, ClosestSet, Task, TaskData},
};
use boson_api::{
    AnnounceCause, AnnounceOutcome, AnnounceResult, AnnounceTarget, EasyHandler, Id, PeerInfo,
};
use std::{any::Any, cell::RefCell, collections::VecDeque, rc::Rc};

pub(crate) struct PeerAnnounceTask {
    base_data: TaskData,

    todo: Rc<RefCell<VecDeque<Rc<RefCell<CandidateNode>>>>>,
    outcomes: RefCell<Vec<AnnounceTarget>>,
    peer: PeerInfo,
    expected_seq: i32,

    dht: Rc<DHT>,
}

const MAX_TODO_ENTRIES: usize = 24;

impl PeerAnnounceTask {
    pub(crate) fn new(dht: Rc<DHT>, peer: PeerInfo, expected_seq: i32) -> Self {
        Self {
            dht,
            base_data: TaskData::new(),
            peer,
            todo: Rc::new(RefCell::new(VecDeque::with_capacity(MAX_TODO_ENTRIES))),
            outcomes: RefCell::new(Vec::new()),
            expected_seq,
        }
    }

    pub(crate) fn result(&self) -> AnnounceResult {
        AnnounceResult::of(self.outcomes.borrow().iter().cloned())
    }

    fn record(&self, node_id: Id, outcome: AnnounceOutcome, cause: Option<AnnounceCause>) {
        let mut outcomes = self.outcomes.borrow_mut();
        if outcomes.iter().any(|t| t.node_id() == &node_id) {
            return;
        }
        outcomes.push(AnnounceTarget::new(node_id, outcome, cause));
    }

    fn record_not_sent(&self, node_id: Id, cause: Option<AnnounceCause>) {
        let mut outcomes = self.outcomes.borrow_mut();
        if let Some(existing) = outcomes.iter_mut().find(|t| t.node_id() == &node_id) {
            *existing = AnnounceTarget::new(node_id, AnnounceOutcome::NotSent, cause);
        } else {
            outcomes.push(AnnounceTarget::new(
                node_id,
                AnnounceOutcome::NotSent,
                cause,
            ));
        }
    }

    pub(crate) fn with_closest(&self, closest: ClosestSet) -> &Self {
        let mut borrowed_todo = self.todo.borrow_mut();
        let mut entries = closest.entries();

        while let Some(cn) = entries.pop() {
            if borrowed_todo.len() >= MAX_TODO_ENTRIES {
                break;
            }
            borrowed_todo.push_back(cn);
        }

        log::debug!(
            "{}#{} added {} eligible nodes to announce queue",
            self.task_name(),
            self.task_id(),
            borrowed_todo.len()
        );
        self
    }
}

impl Task for PeerAnnounceTask {
    fn data(&self) -> &TaskData {
        &self.base_data
    }

    fn data_mut(&mut self) -> &mut TaskData {
        &mut self.base_data
    }

    fn as_task(&self) -> &dyn Task {
        self
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn dht(&self) -> Rc<DHT> {
        self.dht.clone()
    }

    fn iterate(&mut self) {
        while self.can_dorequest() {
            let cn = match self.todo.borrow().front() {
                Some(cn) => cn.clone(),
                _ => break,
            };

            let token = cn.borrow().token();
            if token == 0 {
                log::warn!(
                    "{}#{} skip announcing to {} due to missing token",
                    self.task_name(),
                    self.task_id(),
                    cn.borrow().id(),
                );
                self.record_not_sent(cn.borrow().id().clone(), None);
                self.todo.borrow_mut().pop_front();
                continue;
            }

            let msg = msg::announce_peer_request(self.peer.clone(), token, self.expected_seq);

            let cloned_todo = self.todo.clone();
            let cb = EasyHandler::new(move |_| {
                cloned_todo.borrow_mut().pop_front();
            });
            self.send_call(cn.into(), msg, Some(cb));
        }
    }

    fn call_responded(&mut self, call: &RpcCall) {
        self.record(call.target_id(), AnnounceOutcome::Acknowledged, None);
    }

    fn call_error(&mut self, call: &RpcCall) {
        if let Some(rsp) = call.rsp()
            && let Some(Body::Error(err)) = rsp.body()
        {
            let detail = (!err.description().is_empty()).then(|| err.description().to_owned());
            self.record(
                call.target_id(),
                AnnounceOutcome::Refused,
                Some(AnnounceCause::new(err.code(), detail)),
            );
        } else {
            self.record_not_sent(call.target_id(), None);
        }
    }

    fn call_timeout(&mut self, call: &RpcCall) {
        self.record(call.target_id(), AnnounceOutcome::TimedOut, None);
    }

    fn is_done(&self) -> bool {
        self.todo.borrow().is_empty() && self.data().is_done()
    }
}
