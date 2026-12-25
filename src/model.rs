//! What every check gives back: facts to show and findings to judge.

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Good,
    Info,
    Warn,
    Bad,
}

impl Level {
    pub fn word(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Bad => "bad",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub level: Level,
    pub text: String,
}

#[derive(Clone, Debug, Default)]
pub struct Section {
    pub title: &'static str,
    pub facts: Vec<(String, String)>,
    pub findings: Vec<Finding>,
    /// Parts of the check that could not be done, and why.
    pub unread: Vec<String>,
    /// The check could not be done at all.
    pub error: Option<String>,
}

impl Section {
    pub fn new(title: &'static str) -> Self {
        Self { title, ..Self::default() }
    }

    pub fn fact(&mut self, name: &str, value: impl Into<String>) {
        let value = value.into();
        if !value.is_empty() {
            self.facts.push((name.to_string(), value));
        }
    }

    pub fn good(&mut self, text: impl Into<String>) {
        self.add(Level::Good, text);
    }
    pub fn info(&mut self, text: impl Into<String>) {
        self.add(Level::Info, text);
    }
    pub fn warn(&mut self, text: impl Into<String>) {
        self.add(Level::Warn, text);
    }
    pub fn bad(&mut self, text: impl Into<String>) {
        self.add(Level::Bad, text);
    }

    fn add(&mut self, level: Level, text: impl Into<String>) {
        self.findings.push(Finding { level, text: text.into() });
    }

    pub fn failed(title: &'static str, why: impl Into<String>) -> Self {
        Self { title, error: Some(why.into()), ..Self::default() }
    }

    pub fn unread(&mut self, why: impl Into<String>) {
        self.unread.push(why.into());
    }

    /// Something in it could not be checked.
    pub fn is_unread(&self) -> bool {
        self.error.is_some() || !self.unread.is_empty()
    }

    pub fn worst(&self) -> Option<Level> {
        self.findings.iter().map(|f| f.level).max()
    }
}
