//! What the name of a variable or field says about its value.
//!
//! A name is read as words (`HELIUS_API_KEY`, `heliusApiKey` and `helius-api-key` are HELIUS API
//! KEY). Its last word decides, past a qualifier such as `PROD` or a number: a setting or an id
//! (`TOKEN_MINT`, `SESSION_TIMEOUT`, `API_KEY_HEADER`) is public whatever comes before it. The word
//! before it tells the keys and tokens that are no credentials (`CACHE_KEY`, `NEXT_PAGE_TOKEN`) from
//! those that are.

/// Words separated by blanks.
pub(super) struct Words(pub &'static str);

impl Words {
    pub(super) fn has(&self, word: &str) -> bool {
        self.0.split_ascii_whitespace().any(|w| w == word)
    }
}

/// What a name says about its value, from nothing to a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Naming {
    /// Nothing secret: no such word, or a setting, a count, a public id.
    Public,
    /// A word with many uses (`KEY`, `SEED`, `TOKENS`, `TOKEN_A`): only a value that is plainly secret
    /// material counts.
    Weak,
    /// May hold a secret (`WALLET_KEY`, `AUTH`, `TOKEN`): the value decides.
    Maybe,
    /// Names a secret (`HELIUS_API_KEY`, `GITHUB_TOKEN`, `JWT_SECRET`).
    Secret,
    /// Names a password (`DB_PASSWORD`, `SMTP_PASS`, `GPG_PASSPHRASE`), which can be a plain word.
    Password,
}

/// Letters every name that is not [`Naming::Public`] holds, for a quick answer on the others.
const STEMS: &[&str] = &[
    "KEY", "TOKEN", "SECRET", "PASS", "PWD", "PW", "MNEMONIC", "SEED", "PRIV", "CRED", "AUTH",
    "JWT", "PAT", "SK", "COOKIE", "SESSION", "DSN", "PHRASE", "SENHA",
];

/// Words before `PASS` that make it a step of drawing, a filter or a ticket.
const OTHER_PASSES: Words = Words(
    "BAND BATTLE BLOOM BLUR BOARDING COMPOSITE COMPUTE COPY DEPTH DRAW EFFECT FIRST FORWARD GAME GEOMETRY \
     HIGH LAST LIGHTING LOW MAIN MINT NFT OPAQUE OUTLINE OUTPUT POST RENDER SEASON SECOND SHADER SHADOW \
     SINGLE THIS TRANSPARENT",
);

/// Also in Portuguese and German.
const PASSWORDS: Words =
    Words("PASSWORD PASSWORDS PASSWD PASS PWD PW PASSPHRASE PASSCODE SENHA SENHAS PASSWORT");

/// Last words that can name a secret on their own and have other uses too.
const AMBIGUOUS: Words = Words(
    "CREDENTIAL CREDENTIALS CREDS JWT PAT SK KEYPAIR KEYPAIRS AUTHORIZATION AUTH OAUTH COOKIE \
     SESSION DSN",
);

/// Last words that make a name a setting, a count, an id or a public value.
const ATTRIBUTES: Words = Words(
    "ACCOUNT ACCOUNTS ADDR ADDRESS ADDRESSES AGE ALG ALGO ALGORITHM ALLOWED AMOUNT ARN AT \
     AUDIENCE AUTHORITIES AUTHORITY BACKEND BALANCE BITS BUCKET BUDGET BUMP BUTTON CACHE CALLBACK \
     CHANGE CHARS CHECK CLASS CMD COLUMN COLUMNS COMMAND CONFIRM CONFIRMATION COST COUNT COUNTER \
     COUNTS CURVE DATE DAYS DECIMALS DESC DESCRIPTION DIR DIRECTORY DISABLE DISABLED DOMAIN \
     DRIVER DURATION ENABLE ENABLED ENDPOINT ENDPOINTS ENGINE ENV ERROR EXPIRATION EXPIRES EXPIRY \
     FIELD FIELDS FILE FILENAME FILES FINGERPRINT FLAG FOLDER FORM FORMAT GROUP GROUPS HASHER \
     HASHERS HEADER HEADERS HELP HINT HISTORY HOLDER HOLDERS HOST HOSTNAME HOURS ICON ID IDS \
     INDEX INFO INPUT INTERVAL ISSUER ITERATIONS KIND LABEL LABELS LEN LENGTH LEVEL LIFETIME \
     LIMIT LIMITS LINK LIST LOCATION LOGO MANAGER MAP MAX MESSAGE METADATA METHOD METHODS MIN \
     MINT MINTS MINUTES MODE MODEL MS MSG NAME NAMES NUM NUMBER OPTIONAL OPTIONS ORIGIN ORIGINS \
     OWNER PAGE PARAM PARAMS PATH PATHS PATTERN PERIOD PLACEHOLDER POLICIES POLICY POOL PORT \
     PREFIX PREFIXES PRICE PROGRAM PROGRAMS PROMPT PROVIDER PROVIDERS RATE RATIO REALM REDIRECT \
     REF REFS REGEX REGION REQUIRED RESET ROLE ROLES ROTATION ROUNDS ROUTE ROUTES RULE RULES \
     SCHEMA SCHEME SCOPE SCOPES SCRIPT SECONDS SECS SELECTOR SIGNATURE SIZE SOCK SOCKET SOURCE STANDARD \
     STATE STATUS STORAGE STORE STRATEGY STRENGTH SUBJECT SUFFIX SUPPLY SYMBOL TABLE TENANT TIME \
     TIMEOUT TITLE TOTAL TTL TX TXID TXS TYPE TYPES URI URIS URL URLS USAGE UUID VALIDATION VALIDATOR \
     VALIDATORS VAR VARIABLE VAULT VERSION VIEW",
);

/// Trailing words that only say which of several values it is.
const QUALIFIERS: Words = Words(
    "PROD PRODUCTION DEV DEVELOPMENT STAGING STAGE STG TEST TESTING LOCAL LIVE SANDBOX MAINNET \
     DEVNET TESTNET OLD NEW CURRENT PREVIOUS BACKUP B58 B64 BASE58 BASE64 HEX JSON PEM ENCODED \
     RAW PLAIN VALUE DATA STRING TEXT",
);

/// Words before `KEY` that make it a credential.
const SECRET_KEYS: Words = Words(
    "ACCESS API APP AUTH DECRYPTION DKIM ENCRYPTION HMAC JWT LICENSE MASTER PRIVATE RECOVERY ROLE \
     SECRET SERVER SERVICE SESSION SIGNING UNSEAL WEBHOOK",
);

/// Words before `KEY` that make it a name, mostly.
const NAMED_KEYS: Words = Words(
    "ATTRIBUTE BOARD CATEGORY CONFIG DICT EMPTY ENTRY EVENT EXPECTED EXTRA FEATURE FLAG FUNCTION \
     GROUP GROUPING INVALID LABEL LOCALE MENU MESSAGE METRIC MISSING NATURAL OTHER PLAN PRODUCT \
     PROJECT PROPERTY QUERY QUEUE REACT REGISTRY REQUIRED RESPONSE RESULT ROUTE ROUTING SETTING \
     TAG TEMPLATE THEME TOPIC TRANSLATION TYPE UNKNOWN USAGE VALID",
);

/// Words before `KEY` that make it an index, a hash of something or a public key.
const PLAIN_KEYS: Words = Words(
    "ALLOWED ALT ARROW AUTHORIZED BUCKET CACHE CACHED CMD COLUMN COMPOSITE CONTROL CTRL CURSOR \
     DEDUP DEDUPE DUPLICATE ENTER EPIC ESC ESCAPE FIELD FILE FOREIGN HASH HOT I18N IDEMPOTENCY \
     INDEX ISSUE JIRA JOB JSON KNOWN LOCK LOOKUP MAP MAX META MIN NUM OBJECT PARTITION PRIMARY \
     PUB PUBLIC PUBLISHABLE RANGE RECORD REDIS ROW S3 SHARD SHIFT SHORTCUT SORT SORTED STATE TAB \
     TABLE TASK TICKET UNIQUE VERIFICATION VERIFIER VERIFYING WORKFLOW",
);

/// Words before `TOKEN` that make it an asset or a word of a text.
const ASSETS: Words = Words(
    "BASE BORROW BOS BRIDGED BUY COLLATERAL DEBT DEPOSIT DEST DESTINATION DST EOS FEE FROM GAS \
     GOV GOVERNANCE INPUT LP MASK MEME MINTED NATIVE NFT OUTPUT PAD PAYMENT POOL QUOTE REWARD \
     SELL SPL SRC STAKE STAKED STAKING STOP SWAP TO UNK UTILITY WRAPPED",
);

/// Words before `TOKEN` that make it a position in a list, or a check on a form or a request.
const CURSORS: Words = Words(
    "ABORT AUTHENTICITY CANCEL CANCELLATION CONTINUATION CONTINUE CSRF CURSOR IDEMPOTENCY NEXT PAGE PAGINATION \
     PAGING PREV PREVIOUS RESUME RESUMPTION SCROLL STARTING SYNC XSRF",
);

/// Words that make `…TOKENS` and `…KEYS` a count.
const COUNTS: Words = Words(
    "AVG CACHED COMPLETION CONTEXT INPUT MAX MIN NUM OUTPUT PROMPT REASONING REMAINING TOTAL USED",
);

/// Words before `SEED` that make it key material, not a number or a PDA seed.
const SECRET_SEEDS: Words = Words(
    "ADMIN AUTH BIP39 DEPLOYER ED25519 HD JWT KEYPAIR MASTER PAYER PRIVATE SECRET SIGNER SIGNING \
     WALLET",
);

/// Words before `AUTH` that make it an authority, which is an address (`MINT_AUTH`).
const AUTHORITY_OVER: Words =
    Words("CLOSE FREEZE MINT NONCE POOL PROGRAM STAKE TOKEN UPDATE UPGRADE VAULT VOTE WITHDRAW");

/// Words of a name that says yes or no (`REQUIRE_AUTH`, `IS_SECRET`).
const SWITCHES: Words =
    Words("ALLOW DISABLE ENABLE HAS IS NEEDS NO REQUIRE REQUIRES SKIP SUPPORTS USE");

/// Words that are `…KEY` by their letters only.
const NOT_KEYS: Words =
    Words("DONKEY HOCKEY HOTKEY HOTKEYS JOCKEY MONKEY MONKEYS PASSKEY PASSKEYS TURKEY WHISKEY");

/// The words of `name`, upper-cased: cut at `_`, `-` and `.`, at the capitals of a name in mixed case,
/// before the digits that end a word (`KEY2`), and before a noun written together with what it follows
/// (`apikey`, `PGPASSWORD`).
fn words(name: &str) -> Vec<String> {
    let mixed = name.bytes().any(|b| b.is_ascii_lowercase())
        && name.bytes().any(|b| b.is_ascii_uppercase());
    let mut out = Vec::new();
    for part in name.split(|c: char| !c.is_ascii_alphanumeric()) {
        let bytes = part.as_bytes();
        let mut start = 0;
        for at in 1..=bytes.len() {
            let lower = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_lowercase);
            let upper = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_uppercase);
            // `dbPassword`, `APIKey`
            let capital = mixed && upper(at) && (!upper(at - 1) || lower(at + 1));
            if at == bytes.len() || capital {
                push_word(&part[start..at].to_ascii_uppercase(), &mut out);
                start = at;
            }
        }
    }
    out
}

/// Nouns that end a word they are written together with.
const JOINED: &[&str] = &[
    "PASSWORDS",
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
    "SECRETS",
    "SECRET",
    "TOKENS",
    "TOKEN",
    "MNEMONIC",
    "CREDENTIALS",
    "KEYPAIR",
    "KEYS",
    "KEY",
];

/// Words that end in digits of their own.
const NUMBERED: &[&str] = &["BASE58", "BASE64", "BIP39"];

fn push_word(word: &str, out: &mut Vec<String>) {
    let letters = word.trim_end_matches(|c: char| c.is_ascii_digit());
    if letters.len() >= 3 && letters.len() < word.len() && !NUMBERED.contains(&word) {
        push_word(letters, out);
        out.push(word[letters.len()..].to_string());
        return;
    }
    let noun = JOINED
        .iter()
        .find(|noun| word.len() > noun.len() && word.ends_with(*noun) && !NOT_KEYS.has(word));
    match noun {
        Some(noun) => {
            push_word(&word[..word.len() - noun.len()], out);
            out.push(noun.to_string());
        }
        None if word == "PRIV" => out.push("PRIVATE".to_string()),
        None if !word.is_empty() => out.push(word.to_string()),
        None => {}
    }
}

/// What `name` says about its value ([`Naming`]).
pub(crate) fn naming(name: &str) -> Naming {
    let upper = name.to_ascii_uppercase();
    if !STEMS.iter().any(|stem| upper.contains(stem)) {
        return Naming::Public;
    }
    // `i.key` in minified code
    let name = match name.split_once('.') {
        Some((owner, member)) if owner.len() == 1 => member,
        _ => name,
    };
    let words = words(name);
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    // A `pat` is a pattern, a `PAT` a personal access token.
    if words.last() == Some(&"PAT") && !name.contains("PAT") {
        return Naming::Public;
    }
    of_words(&words)
}

fn of_words(words: &[&str]) -> Naming {
    let qualifies = |word: &str| {
        QUALIFIERS.has(word)
            || word.bytes().all(|b| b.is_ascii_digit())
            || (word.len() == 2
                && word.starts_with('V')
                && word.ends_with(|c: char| c.is_ascii_digit()))
    };
    let end = words
        .iter()
        .rposition(|word| !qualifies(word))
        .map_or(0, |at| at + 1);
    let (Some((&head, before)), numbered) = (words[..end].split_last(), end < words.len()) else {
        return Naming::Public;
    };
    let last = before.last().copied().unwrap_or_default();
    let any = |list: &Words| before.iter().any(|word| list.has(word));
    if any(&SWITCHES) {
        return Naming::Public;
    }
    // One word can be anything: `TOKEN_2022`, `KEY_1`.
    let alone = before.is_empty();
    match head {
        "PWD" | "OLDPWD" if alone && !numbered => Naming::Public,
        "PASS" if OTHER_PASSES.has(last) => Naming::Public,
        head if PASSWORDS.has(head) => Naming::Password,
        "SECRET" | "MNEMONIC" => Naming::Secret,
        "PHRASE" | "WORDS" if any(&Words("SEED RECOVERY MNEMONIC BACKUP SECRET")) => Naming::Secret,
        "TOKEN" if CURSORS.has(last) => Naming::Public,
        "TOKEN" if ASSETS.has(last) || (alone && numbered) => Naming::Weak,
        "TOKEN" if alone => Naming::Maybe,
        "TOKEN" => Naming::Secret,
        // The handshake of a WebSocket, and the id of the key that git signs with.
        "KEY" if before == ["SEC", "WEB", "SOCKET"] || before == ["USER", "SIGNING"] => {
            Naming::Public
        }
        "KEY" if any(&Words("PUBLIC PUB")) || PLAIN_KEYS.has(last) => Naming::Public,
        "KEY" if SECRET_KEYS.has(last) => Naming::Secret,
        "KEY" if alone || NAMED_KEYS.has(last) => Naming::Weak,
        "KEY" => Naming::Maybe,
        // Rails: `SECRET_KEY_BASE`
        "BASE" if before.ends_with(&["SECRET", "KEY"]) => Naming::Secret,
        "TOKENS" | "KEYS" if any(&COUNTS) => Naming::Public,
        "KEYS" if any(&Words("PUBLIC PUB")) || PLAIN_KEYS.has(last) => Naming::Public,
        "KEYS" if SECRET_KEYS.has(last) => Naming::Secret,
        "TOKENS" | "KEYS" if alone || NAMED_KEYS.has(last) => Naming::Weak,
        "TOKENS" | "KEYS" => Naming::Maybe,
        "SEED" | "SEEDS" if any(&SECRET_SEEDS) => Naming::Maybe,
        "SEED" | "SEEDS" | "SECRETS" | "PRIVATE" => Naming::Weak,
        "SESSION" if alone => Naming::Weak,
        "AUTH" if matches!(last, "REDIS" | "BASIC") => Naming::Secret,
        "AUTH" if AUTHORITY_OVER.has(last) => Naming::Public,
        // `GOOGLE_APPLICATION_CREDENTIALS` is a path.
        "CREDENTIALS" if last == "APPLICATION" => Naming::Public,
        head if AMBIGUOUS.has(head) => Naming::Maybe,
        // `Authorization: …` as one value.
        "HEADER" | "HEADERS" if any(&Words("AUTH AUTHORIZATION OAUTH")) => Naming::Weak,
        head if ATTRIBUTES.has(head) => Naming::Public,
        "HASH" | "SALT" | "PEPPER" => match of_words(before) {
            Naming::Secret | Naming::Password => Naming::Maybe,
            other => other,
        },
        // Another word after the noun: `GITHUB_TOKEN_READONLY`, `TOKEN_LAUNCH`.
        _ => {
            let noun = |word: &&str| of_words(&[word]) > Naming::Public;
            let inner = match before.iter().rposition(noun) {
                Some(at) => of_words(&before[..=at]),
                None => return Naming::Public,
            };
            // Arms, not `min`: rustc 1.99 gets that wrong here at opt-level 2 and 3.
            match inner {
                Naming::Public => Naming::Public,
                Naming::Weak | Naming::Maybe => Naming::Weak,
                Naming::Secret | Naming::Password => Naming::Maybe,
            }
        }
    }
}

/// Names of a URL with a user and a password in it.
const DATABASE_URLS: &[&str] = &[
    "DATABASE_URL",
    "DB_URL",
    "REDIS_URL",
    "MONGO_URL",
    "MONGO_URI",
    "MONGODB_URL",
    "MONGODB_URI",
];

/// RPC providers that put the key in the URL.
const RPC_PROVIDERS: &[&str] = &[
    "ALCHEMY",
    "ANKR",
    "CHAINSTACK",
    "GETBLOCK",
    "HELIUS",
    "INFURA",
    "QUICKNODE",
    "SHYFT",
    "SYNDICA",
    "TRITON",
];

/// Whether the environment variable `name` holds a secret, going by the name alone: the deny on
/// printing it ([`crate::gates::envread::decide_bash`]) and the ask on sending it.
///
/// - A name that says so ([`Naming::Maybe`] and up), but not `PASS`, the count of passed tests, nor a
///   single lower-case word, a script's own variable (`for key in …`, `token=$(…)`).
/// - A database or Redis URL, and the RPC URL of a provider that puts the key in it.
pub fn is_secret_env_name(name: &str) -> bool {
    let name = name.trim();
    let upper = name.to_ascii_uppercase();
    let holds = |parts: &[&str]| parts.iter().any(|part| upper.contains(part));
    if holds(DATABASE_URLS) || (upper.contains("RPC_URL") && holds(RPC_PROVIDERS)) {
        return true;
    }
    let local = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    upper != "PASS" && !name.bytes().all(local) && naming(name) >= Naming::Maybe
}

/// Whether the environment variable `name` holds a secret and can't be an account on a chain, as
/// `TOKEN`, `BASE_TOKEN` and `PROGRAM_KEY` can.
pub(crate) fn names_no_account(name: &str) -> bool {
    is_secret_env_name(name) && naming(name) != Naming::Maybe
}

/// Words before `KEY` and `SECRET` that make it the key of a wallet.
const WALLETS: Words = Words("DEPLOYER PAYER SIGNER SOLANA WALLET");

/// Services whose API credential is called a private key.
const PRIVATE_API_KEYS: Words = Words("BRAINTREE IMAGEKIT KLAVIYO MAILGUN RECAPTCHA");

/// Whether the environment variable `name` holds what a wallet or another signer signs with: a
/// private key, a seed phrase, a keypair (`PRIVATE_KEY`, `MNEMONIC`, `DEPLOYER_KEY`,
/// `SOLANA_SECRET_KEY`). It is used on this machine, and no service takes it as a credential.
pub(crate) fn names_wallet_key(name: &str) -> bool {
    let words = words(name.trim());
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let numbered = |word: &str| word.bytes().all(|b| b.is_ascii_digit());
    let end = words
        .iter()
        .rposition(|w| !QUALIFIERS.has(w) && !numbered(w));
    let Some((&head, before)) = end.and_then(|end| words[..=end].split_last()) else {
        return false;
    };
    let last = before.last().copied().unwrap_or_default();
    let any = |list: &Words| before.iter().any(|word| list.has(word));
    match head {
        "MNEMONIC" | "KEYPAIR" => true,
        "PHRASE" | "WORDS" => any(&Words("SEED RECOVERY MNEMONIC BACKUP SECRET")),
        // A lower-case `seed` is a script's own number.
        "SEED" => any(&SECRET_SEEDS) || name.trim() == "SEED",
        "KEY" if last == "PRIVATE" => !any(&PRIVATE_API_KEYS),
        "KEY" if last == "SECRET" => any(&WALLETS),
        "KEY" => matches!(last, "DEPLOYER" | "PAYER" | "SIGNER"),
        "SECRET" => any(&WALLETS),
        _ => false,
    }
}

/// Letters of a name that says its value is private: a private key, a secret, a seed, a mnemonic, a
/// keypair, a phrase or a password.
const PRIVATE_STEMS: &[&str] = &[
    "PRIV", "SECRET", "SEED", "MNEMONIC", "KEYPAIR", "PHRASE", "PASS", "PWD", "SENHA",
];

/// Whether `name` is that of a token that can be an asset: its last word, past a qualifier or a number,
/// is `TOKEN` or `TOKENS` (`USDC_TOKEN`, `usdcToken`), and it says nothing private ([`PRIVATE_STEMS`],
/// the words `SK` and `PW`, the key of a wallet, [`names_wallet_key`]). A public key in its value can be
/// the token's mint; one under any other name of a secret (`SIGNING_KEY`, `PRIVATE_TOKEN`) can be a seed.
pub(super) fn names_asset_token(name: &str) -> bool {
    let words = words(name);
    let numbered = |word: &str| word.bytes().all(|b| b.is_ascii_digit());
    let last = words
        .iter()
        .rev()
        .find(|word| !QUALIFIERS.has(word) && !numbered(word));
    let upper = name.to_ascii_uppercase();
    let private = PRIVATE_STEMS.iter().any(|stem| upper.contains(stem))
        || words
            .iter()
            .any(|word| matches!(word.as_str(), "SK" | "PW"))
        || names_wallet_key(name);
    last.is_some_and(|word| matches!(word.as_str(), "TOKEN" | "TOKENS")) && !private
}

/// Whether a URL under `name` can hold a key in its path (`RPC_URL`, `SLACK_WEBHOOK_URL`).
pub(crate) fn names_keyed_url(name: &str) -> bool {
    const PARTS: &[&str] = &[
        "DATABASE",
        "DB",
        "DSN",
        "GRPC",
        "MONGO",
        "MONGODB",
        "NODE",
        "REDIS",
        "RPC",
        "SOCKET",
        "WEBHOOK",
        "WEBSOCKET",
        "WS",
        "WSS",
    ];
    naming(name) > Naming::Public
        || words(name)
            .iter()
            .any(|word| PARTS.contains(&word.as_str()))
}

/// The narrow key-name set whose literal value is key material on its own (the `.env.schema`
/// content guard, [`super::contains_key_material`]): `*_API_KEY`, `*_SECRET`, `*_TOKEN`,
/// `*PASSWORD*`, `*PRIVATE_KEY`, and `*_KEY` naming a secret, private, auth or access key.
/// Words such as `SESSION` or `AUTH` alone don't count: a schema default like
/// `SESSION_TIMEOUT=3600` must not deny the whole file.
pub(crate) fn names_secret_value(key: &str) -> bool {
    let key = key.trim().to_ascii_uppercase();
    key.ends_with("_API_KEY")
        || key == "API_KEY"
        || key.ends_with("_SECRET")
        || key == "SECRET"
        || key.ends_with("_TOKEN")
        || key == "TOKEN"
        || key.contains("PASSWORD")
        || key.contains("_SECRET_")
        || key.ends_with("PRIVATE_KEY")
        || (key.ends_with("_KEY")
            && ["SECRET", "PRIVATE", "AUTH", "ACCESS"]
                .iter()
                .any(|w| key.contains(w)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_that_is_no_account() {
        for name in
            "OPENAI_API_KEY GITHUB_TOKEN PRIVATE_KEY DB_PASSWORD JWT_SECRET DATABASE_URL MNEMONIC"
                .split(' ')
        {
            assert!(names_no_account(name), "{name}");
        }
        for name in "TOKEN PROGRAM_KEY ACCOUNT_KEY BASE_TOKEN TOKEN_MINT MINT WALLET SIGNATURE PUBLIC_KEY key".split(' ') {
            assert!(!names_no_account(name), "{name}");
        }
    }

    #[test]
    fn names_of_a_wallets_key() {
        for name in "PRIVATE_KEY SOLANA_PRIVATE_KEY privateKey WALLET_PRIVATE_KEY_BASE58 PRIVKEY PRIVATE_KEY_2 \
                     MNEMONIC WALLET_MNEMONIC SEED SEED_PHRASE SECRET_RECOVERY_PHRASE WALLET_SEED PAYER_SEED \
                     KEYPAIR PAYER_KEYPAIR SOLANA_KEYPAIR_JSON WALLET_SECRET WALLET_SECRET_KEY SOLANA_SECRET_KEY \
                     DEPLOYER_KEY DEPLOYER_SECRET_KEY PAYER_KEY PAYER_SECRET_KEY SIGNER_KEY DEPLOYER_KEY_DEVNET"
            .split_whitespace()
        {
            assert!(names_wallet_key(name), "{name}");
        }
        for name in "STRIPE_SECRET_KEY AWS_SECRET_ACCESS_KEY OPENAI_API_KEY SECRET_KEY JWT_SECRET CLIENT_SECRET \
                     SUPABASE_SERVICE_ROLE_KEY HELIUS_API_KEY GITHUB_TOKEN DB_PASSWORD KLAVIYO_PRIVATE_KEY \
                     MAILGUN_PRIVATE_API_KEY WALLET_PUBLIC_KEY WALLET_ADDRESS WALLET SOLANA_RPC_URL PAYER \
                     RANDOM_SEED VAULT_SEED seed mnemonics KEYPAIR_PATH SOLANA_KEYPAIR_FILE PRIVATE_KEY_PATH \
                     WALLET_API_KEY WALLETCONNECT_PROJECT_ID PHRASE KEY TOKEN"
            .split_whitespace()
        {
            assert!(!names_wallet_key(name), "{name}");
        }
    }

    #[test]
    fn names_are_read_as_words() {
        for (name, want) in [
            ("HELIUS_API_KEY", "HELIUS API KEY"),
            ("heliusApiKey", "HELIUS API KEY"),
            ("helius-api-key", "HELIUS API KEY"),
            ("apikey", "API KEY"),
            ("APIKey", "API KEY"),
            ("SecretAccessKey", "SECRET ACCESS KEY"),
            ("spring.datasource.password", "SPRING DATASOURCE PASSWORD"),
            ("PGPASSWORD", "PG PASSWORD"),
            ("privkey", "PRIVATE KEY"),
            ("API_KEY2", "API KEY 2"),
            ("S3_KEY", "S3 KEY"),
            ("nextPageToken", "NEXT PAGE TOKEN"),
            ("tokenID", "TOKEN ID"),
            ("MONKEY", "MONKEY"),
            ("KEYWORD", "KEYWORD"),
            ("", ""),
            ("__", ""),
        ] {
            assert_eq!(words(name).join(" "), want, "{name}");
        }
    }

    #[test]
    fn a_name_says_how_secret_its_value_is() {
        use Naming::{Maybe, Password, Public, Secret, Weak};
        for (level, names) in [
            (
                Password,
                "DB_PASSWORD dbPassword PGPASSWORD PGPASSWD SMTP_PASS MYSQL_PWD MYSQL_ROOT_PW \
                 GPG_PASSPHRASE PASSWORD password DB_PASSWORD_PROD ADMIN_PASSWORD2 \
                 spring.datasource.password PASS DB_SENHA senha PASSWORT",
            ),
            (
                Secret,
                "HELIUS_API_KEY API_KEY apiKey apikey API_KEY_PROD OPENAI_API_KEY_2 JWT_SECRET \
                 clientSecret CLIENT_SECRET_VALUE GITHUB_TOKEN VAULT_TOKEN NPM_TOKEN accessToken SessionToken \
                 MY_TOKEN A_TOKEN AWS_SECRET_ACCESS_KEY SecretAccessKey SECRET_KEY SECRET_KEY_BASE \
                 PRIVATE_KEY SIGNING_KEY ENCRYPTION_KEY SUPABASE_SERVICE_ROLE_KEY WALLET_MNEMONIC \
                 SEED_PHRASE RECOVERY_PHRASE SECRET API_KEYS api_keys SecretString REDIS_AUTH \
                 BASIC_AUTH AUTH_TOKEN MINT_AUTH_KEY",
            ),
            (
                Maybe,
                "WALLET_KEY ADMIN_KEY HELIUS_KEY STRIPE_KEY KEYPAIR SOLANA_KEYPAIR JWT GH_PAT \
                 STRIPE_SK AUTH SMTP_AUTH NPM_AUTH MINT_AUTH_KEYPAIR COOKIE SESSION_COOKIE AUTHORIZATION SENTRY_DSN TOKEN token \
                 SIGNER_SEED WALLET_SEED JWT_SEED GITHUB_TOKEN_READONLY API_KEY_ALICE PASSWORD_HASH \
                 PASSWORD_SALT API_TOKENS OPENAI_KEYS APP_CREDENTIALS SECRET_SAUCE",
            ),
            (
                Weak,
                "KEY key KEYS SEED seed VAULT_SEED RANDOM_SEED TOKENS tokens TOKEN_A TOKEN_2022 TOKEN_1 \
                 INPUT_TOKEN quoteToken i.key TOKEN_LAUNCH SECRETS PRIVATE private SESSION AUTH_HEADERS \
                 KEY_1 PROJECT_KEY queryKey FUNCTION_KEY",
            ),
            (
                Public,
                "PATH HOME PWD OLDPWD MONKEY KEYBOARD KEYWORD KEY_PREFIX KEY_NAME SSH_KEY_NAME KEY_ID \
                 AWS_ACCESS_KEY_ID TOKEN_MINT TOKEN_ACCOUNT TOKEN_SYMBOL TOKEN_DECIMALS TOKEN_NAME \
                 tokenProgram token_standard TOKEN_TTL TOKEN_URL MAX_TOKENS max_tokens prompt_tokens \
                 AUTH_MODE AUTH_URL AUTH_ENABLED AUTH_DOMAIN NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN \
                 SESSION_ID SESSION_TIMEOUT PASS_RATE PASSWORD_MIN PASSWORD_RESET PASSWORD_HASHERS \
                 SECRET_NAME secretName PUBKEY SOLANA_PUBKEY PUBLIC_KEY MINT_PUBLIC_KEY publicKey \
                 pubkey verifyingKey UPGRADE_AUTHORITY AUTHOR AUTHOR_NAME SSH_AUTH_SOCK PRIVATE_KEY_PATH \
                 SOLANA_KEYPAIR_PATH DB_PASSWORD_FILE CACHE_KEY ISSUE_KEY S3_KEY PRIMARY_KEY sortKey \
                 NEXT_PAGE_TOKEN nextPageToken next_token pagination_token continuationToken CSRF_TOKEN \
                 REQUIRE_AUTH TOKENIZERS_PARALLELISM PYTHONHASHSEED ANCHOR_WALLET CLIENT_ID COMPASS_MODE \
                 MAX_KEYS API_KEY_HEADER SECRET_ENV Sec-WebSocket-Key user.signingkey authenticity_token \
                 renderPass this.renderPass shadowPass mintPass pat url_pat compat PATTERN \
                 GOOGLE_APPLICATION_CREDENTIALS MINT_AUTH mintAuth NEW_MINT_AUTH MINT_AUTH_DEVNET \
                 FREEZE_AUTH UPGRADE_AUTH UPDATE_AUTH CLOSE_AUTH WITHDRAW_AUTH STAKE_AUTH VOTE_AUTH \
                 NONCE_AUTH PROGRAM_AUTH TOKEN_AUTH POOL_AUTH VAULT_AUTH",
            ),
        ] {
            for name in names.split_whitespace() {
                assert_eq!(naming(name), level, "{name}");
            }
        }
    }

    #[test]
    fn a_variable_is_secret_by_its_name_alone() {
        for name in "HELIUS_API_KEY GITHUB_TOKEN AWS_SECRET_ACCESS_KEY DB_PASSWORD DB_PASS DB_PWD \
                     GPG_PASSPHRASE PRIVATE_KEY KEYPAIR WALLET_SEED SEED_PHRASE TOKEN PASSWORD JWT \
                     DATABASE_URL REDIS_URL MONGODB_URI HELIUS_RPC_URL GITHUB_PAT GH_PAT api_key \
                     db_password apiKey"
            .split_whitespace()
        {
            assert!(is_secret_env_name(name), "{name}");
        }
        for name in "MAX_TOKENS TOKEN_ACCOUNT TOKEN_SYMBOL TOKEN_DECIMALS ISSUE_KEY CACHE_KEY KEYWORD SEED \
                     KEY key token password pass PASS SESSION session AUTH_MODE SOLANA_RPC_URL RPC_URL \
                     NEXT_PAGE_TOKEN CSRF_TOKEN SOLANA_PRIVATE_KEY_PATH TOKEN_IN AUTH_URL PATH pat secret \
                     apikey mnemonic keypair key1 token2 PATTERN COMPAT url_pat"
            .split_whitespace()
        {
            assert!(!is_secret_env_name(name), "{name}");
        }
    }
}
