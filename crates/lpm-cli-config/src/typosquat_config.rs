pub const TYPOSQUAT_GUARD_KEY: &str = "typosquat-guard";
pub const TYPOSQUAT_GUARD_VALUES: &[&str] = &["default", "on", "off"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TyposquatGuardSelection {
    Default,
    On,
    Off,
}

impl TyposquatGuardSelection {
    pub fn parse(input: &str) -> Option<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "default" => Some(Self::Default),
            "on" | "true" | "1" | "yes" | "enabled" => Some(Self::On),
            "off" | "false" | "0" | "no" | "disabled" => Some(Self::Off),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::On => "on",
            Self::Off => "off",
        }
    }

    pub fn disables_guard(self) -> bool {
        matches!(self, Self::Default | Self::Off)
    }

    pub fn loosens(self, floor: Self) -> bool {
        self.rank() < floor.rank()
    }

    fn rank(self) -> u8 {
        match self {
            Self::Default | Self::Off => 0,
            Self::On => 1,
        }
    }
}
