//! Небольшой читатель флагов CLI: флаги можно задавать в любом порядке.

use super::CliError;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub(crate) struct Args {
    items: Vec<String>,
}

impl Args {
    pub(crate) fn new(rest: &[String]) -> Args {
        Args {
            items: rest.to_vec(),
        }
    }
    pub(crate) fn value(&mut self, name: &'static str) -> Result<Option<String>, CliError> {
        let Some(pos) = self.items.iter().position(|a| a == name) else {
            return Ok(None);
        };
        if pos + 1 >= self.items.len() {
            return Err(CliError::MissingArg(name));
        }
        let value = self.items.remove(pos + 1);
        self.items.remove(pos);
        Ok(Some(value))
    }
    pub(crate) fn flag(&mut self, name: &'static str) -> bool {
        let before = self.items.len();
        self.items.retain(|a| a != name);
        before != self.items.len()
    }
    pub(crate) fn take_first(&mut self) -> Option<String> {
        if self.items.is_empty() {
            None
        } else {
            Some(self.items.remove(0))
        }
    }
    pub(crate) fn tail(&mut self) -> Vec<String> {
        core::mem::take(&mut self.items)
    }
    pub(crate) fn finish(&self, command: &str) -> Result<(), CliError> {
        if self.items.is_empty() {
            Ok(())
        } else {
            Err(CliError::ExtraArgs(format!(
                "{command} {}",
                self.items.join(" ")
            )))
        }
    }
}
