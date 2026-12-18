//! The one error type of this crate.

use std::fmt;
use std::time::Duration;

/// A `Result` whose error is [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// What the API answered when it refused a call: the HTTP status and the error's `code`, `message` and `fix`.
///
/// Every text in it has API keys, bearer tokens and the client's own key replaced by `[REDACTED]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApiError {
    /// The HTTP status, such as `404`.
    pub status: u16,
    /// The machine-readable code, such as `not_found`, `quota_sandboxes` or `payment_method_required`. An answer that
    /// carries no error object (a proxy's HTML page) has the code `error`.
    pub code: String,
    /// What went wrong, in one sentence.
    pub message: String,
    /// One sentence naming the call or setting that fixes it, when the API gives one.
    pub fix: Option<String>,
    /// Whether the same call can succeed later unchanged (capacity, rate limits, 5xx), from the answer's `retryable`
    /// and `X-Retryable`; without either, true for HTTP 429 and 5xx. Always false for [`Error::PaymentRequired`].
    pub retryable: bool,
    /// How long the API asked to wait before trying again: its `Retry-After` header, in seconds or as a date.
    pub retry_after: Option<Duration>,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}: {}", self.status, self.code, self.message)?;
        if let Some(fix) = &self.fix {
            write!(f, " Fix: {fix}")?;
        }
        Ok(())
    }
}

/// Everything that can go wrong in a call.
///
/// No variant's `Debug` or `Display` shows the API key: the client's key and every BlinkVM key form are replaced by
/// `[REDACTED]` before an error is made.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The API refused the call: any answer that is not a 2xx, except a payment refusal.
    Api(ApiError),
    /// Money stops the team from starting sandboxes (no card, no credit, a spent free credit or a spending cap): HTTP
    /// 402, the code `payment_method_required`, or any refusal that names the console's billing page, such as
    /// `insufficient_credits` or `monthly_cap_reached`. `fix` says what to do; `billing_url` is the page that does it.
    /// It is never resent: the same call gets the same answer until a person acts.
    PaymentRequired {
        /// The API's answer.
        error: ApiError,
        /// The console's billing page for the team (the answer's `billingUrl`), where a person adds a card or credits.
        billing_url: Option<String>,
    },
    /// No API key: none was passed and `BLINK_SANDBOX_API_KEY` is not set.
    MissingApiKey,
    /// An argument was refused before any request was sent, such as a sandbox ID with a `/` in it or a base URL that is
    /// not `http` or `https`.
    InvalidArgument(String),
    /// The request could not be sent or its answer could not be read: DNS, TLS, a refused or cut connection, or the
    /// client's timeout.
    Transport {
        /// The method and path of the call, then what failed.
        message: String,
        /// Whether the client's own timeout ended the call.
        timeout: bool,
    },
    /// The API answered with a success status, but not with the JSON this client reads.
    Decode {
        /// The answer's HTTP status.
        status: u16,
        /// What could not be read.
        message: String,
    },
}

/// The fix for a missing key, shown by [`Error::MissingApiKey`].
const NO_KEY_FIX: &str = "create a key at https://app.blinkvm.dev/app/keys and set BLINK_SANDBOX_API_KEY, \
     or pass one to Client::new";

impl Error {
    /// The API's answer, for [`Error::Api`] and [`Error::PaymentRequired`].
    pub fn api(&self) -> Option<&ApiError> {
        match self {
            Error::Api(e) | Error::PaymentRequired { error: e, .. } => Some(e),
            _ => None,
        }
    }

    /// The HTTP status of the API's answer, when it refused the call or its answer could not be read.
    pub fn status(&self) -> Option<u16> {
        match self {
            Error::Decode { status, .. } => Some(*status),
            _ => self.api().map(|e| e.status),
        }
    }

    /// The API's error code, such as `not_found`.
    pub fn code(&self) -> Option<&str> {
        self.api().map(|e| e.code.as_str())
    }

    /// The API's message.
    pub fn message(&self) -> Option<&str> {
        self.api().map(|e| e.message.as_str())
    }

    /// One sentence that fixes the error: the API's `fix`, or for [`Error::MissingApiKey`] where a key comes from.
    pub fn fix(&self) -> Option<&str> {
        match self {
            Error::MissingApiKey => Some(NO_KEY_FIX),
            _ => self.api().and_then(|e| e.fix.as_deref()),
        }
    }

    /// The console's billing page, for [`Error::PaymentRequired`] when the API named it.
    pub fn billing_url(&self) -> Option<&str> {
        match self {
            Error::PaymentRequired { billing_url, .. } => billing_url.as_deref(),
            _ => None,
        }
    }

    /// Whether the same call may succeed later: the API's `retryable`, and true for a transport failure.
    pub fn is_retryable(&self) -> bool {
        match self {
            Error::Transport { .. } => true,
            _ => self.api().is_some_and(|e| e.retryable),
        }
    }

    /// How long the API asked to wait before trying again (its `Retry-After`).
    pub fn retry_after(&self) -> Option<Duration> {
        self.api().and_then(|e| e.retry_after)
    }

    /// True when the API answered 404: the sandbox, or the file a call names, does not exist.
    pub fn is_not_found(&self) -> bool {
        self.status() == Some(404)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Api(e) => e.fmt(f),
            Error::PaymentRequired { error, billing_url } => {
                // The fix leads, so the first words a person reads say what to do.
                match &error.fix {
                    Some(fix) => write!(
                        f,
                        "{fix} ({} {}: {})",
                        error.status, error.code, error.message
                    )?,
                    None => write!(f, "{} {}: {}", error.status, error.code, error.message)?,
                }
                match billing_url {
                    Some(url)
                        if !error
                            .fix
                            .as_deref()
                            .is_some_and(|fix| fix.contains(url.as_str())) =>
                    {
                        write!(f, " Billing page: {url}")
                    }
                    _ => Ok(()),
                }
            }
            Error::MissingApiKey => write!(f, "No BlinkVM API key. Fix: {NO_KEY_FIX}."),
            Error::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Error::Transport { message, .. } => f.write_str(message),
            Error::Decode { status, message } => {
                write!(f, "{status}: the API's answer could not be read: {message}")
            }
        }
    }
}

impl std::error::Error for Error {}
