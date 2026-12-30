//! CLI. `analyze` prints the details as JSON; `decode` and `translate` print the converted log.

use logchecker::logchecker::{Logchecker, VERSION};
use logchecker::{charset, php, translator};
use std::ffi::OsStr;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "Usage:
  logchecker analyze [-o <out_file>] <file>
  logchecker decode [-o <out_file>] <file>
  logchecker translate [-l|--language <code>] [-o <out_file>] <file>

Global options: -V/--version, -h/--help";

fn stdout(data: &[u8]) -> Result<(), String> {
    let mut out = io::stdout().lock();
    match out.write_all(data).and_then(|_| out.flush()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(format!("stdout: {e}")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{e}\n\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}

fn version() -> Result<ExitCode, String> {
    stdout(format!("logchecker {VERSION}\n").as_bytes())?;
    Ok(ExitCode::SUCCESS)
}

fn help() -> Result<ExitCode, String> {
    stdout(format!("{USAGE}\n").as_bytes())?;
    Ok(ExitCode::SUCCESS)
}

fn run() -> Result<ExitCode, String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let Some(cmd) = args.first() else {
        stdout(format!("logchecker {VERSION}\n\n{USAGE}\n").as_bytes())?;
        return Ok(ExitCode::SUCCESS);
    };
    let cmd = cmd.to_str().ok_or("Invalid command name")?;
    if matches!(cmd, "-V" | "--version") {
        return version();
    }
    if matches!(cmd, "help" | "--help" | "-h") {
        return help();
    }
    let mut file = None;
    let mut output = None;
    let mut language = None;
    let mut positional = false;
    let mut args = args[1..].iter().map(|a| a.as_os_str());
    while let Some(arg) = args.next() {
        if positional || !arg.as_encoded_bytes().starts_with(b"-") || arg == "-" {
            if file.replace(Path::new(arg)).is_some() {
                return Err("Too many arguments.".into());
            }
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            if let Some(path) = arg.as_bytes().strip_prefix(b"-o=") {
                output = Some(Path::new(OsStr::from_bytes(path)));
                continue;
            }
        }
        let option = arg.to_str().ok_or("Invalid option name")?;
        let (name, inline) = match option.split_once('=') {
            Some((name, value)) => (name, Some(OsStr::new(value))),
            None => (option, None),
        };
        match name {
            "--" if inline.is_none() => positional = true,
            "-V" | "--version" if inline.is_none() => return version(),
            "-h" | "--help" if inline.is_none() => return help(),
            "-o" | "-l" | "--language" if name == "-o" || cmd == "translate" => {
                let value = inline
                    .or_else(|| args.next())
                    .ok_or_else(|| format!("The \"{name}\" option requires a value."))?;
                if name == "-o" {
                    output = Some(Path::new(value));
                } else {
                    language = Some(value.to_str().ok_or("Invalid language code")?);
                }
            }
            _ => return Err(format!("The \"{name}\" option does not exist.")),
        }
    }
    if !matches!(cmd, "analyze" | "analyse" | "decode" | "translate") {
        return Err(format!("Command \"{cmd}\" is not defined."));
    }
    let file = file.ok_or("Not enough arguments (missing: \"file\").")?;
    if !file.exists() {
        stdout(b"Invalid file\n")?;
        return Ok(ExitCode::FAILURE);
    }
    let read_error = |e: io::Error| format!("{}: {e}", file.display());
    let data = if matches!(cmd, "analyze" | "analyse") {
        let mut lc = Logchecker::new();
        lc.new_file(file).map_err(read_error)?;
        lc.parse();
        let json = lc.details_json().ok_or("Log details are not valid UTF-8")?;
        let mut json = php::json_encode_pretty(&json);
        if output.is_none() {
            json.push('\n');
        }
        json.into_bytes()
    } else {
        let raw = std::fs::read(file).map_err(read_error)?;
        let log = charset::decode_encoding(&raw)
            .map_err(|()| "Could not properly decode log encoding")?;
        if cmd == "translate" {
            translate(&log, language, output.is_none())?
        } else {
            log
        }
    };
    match output {
        Some(path) => std::fs::write(path, data).map_err(|e| format!("{}: {e}", path.display()))?,
        None => stdout(&data)?,
    }
    Ok(ExitCode::SUCCESS)
}

fn translate(log: &[u8], language: Option<&str>, announce: bool) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(log).map_err(|_| "Invalid UTF-8")?;
    let detected;
    let (code, label) = match language {
        Some(code) => (code, code.to_owned()),
        None => {
            detected =
                translator::get_language(text).ok_or("Could not determine language of EAC log")?;
            (
                detected.code.as_str(),
                format!("{} ({})", detected.name, detected.name_english),
            )
        }
    };
    let translated = translator::translate(text, code)?;
    if announce {
        stdout(format!("Translating from {label} to English\n").as_bytes())?;
    }
    Ok(translated.into_bytes())
}
