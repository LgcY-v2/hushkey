//! The approval window. It runs as a process of its own and never holds a key.

use serde::{Deserialize, Serialize};

/// Everything here was observed by the helper. The asking program supplies no text.
#[derive(Debug, Deserialize, Serialize)]
pub struct Question {
    /// Name of the agent at the top of the process tree, when its signer is known.
    pub asker: Option<String>,
    pub signer: Option<String>,
    pub program: String,
    pub args: String,
    pub key: String,
    pub host: String,
    pub folder: String,
    pub standing: Standing,
    /// Questions waiting behind this one.
    pub waiting: usize,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Standing {
    /// The program holds a stand-in.
    StandIn,
    /// The program will hold the real value, such as a database password.
    HandedOver,
    /// The person asked to be asked every time, with Windows Hello.
    EveryTime,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Answer {
    No,
    Once,
    Project,
}
