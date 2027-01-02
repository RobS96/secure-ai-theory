//! Plain-language wording for results and terms, shown when the reader turns
//! on "plain language" (and in the Focus and Dyslexia presets).

use secure_ai_theory::model::{Reasoning, Status};

/// A status in everyday words.
pub fn status_words(status: Status) -> &'static str {
    match status {
        Status::Pass => "Good",
        Status::Info => "For your information",
        Status::Skip => "Could not check",
        Status::Warn => "Worth a look",
        Status::Fail => "Needs fixing",
    }
}

/// How a layer reasons, in everyday words.
pub fn reasoning(r: Reasoning) -> &'static str {
    match r {
        Reasoning::Deductive => {
            "It reasons deductively: if the starting facts are true, the conclusion must be true too."
        }
        Reasoning::Inductive => {
            "It reasons inductively: from the attacks seen so far to the ones to expect next."
        }
        Reasoning::Abductive => {
            "It reasons abductively: it looks for the explanation that fits the signs best, and rules out the others."
        }
    }
}

/// What a check looks at and why it matters, in short sentences.
pub fn explain(check_id: &str) -> Option<(&'static str, &'static str)> {
    Some(match check_id {
        "SAIT-CORE-01" => (
            "Is the disk encrypted?",
            "If the computer is lost or stolen, encryption stops anyone reading your files, prompts or saved AI chats.",
        ),
        "SAIT-CORE-02" => (
            "Is the firewall on?",
            "The firewall stops other computers on the network from connecting to programs on this one.",
        ),
        "SAIT-CORE-03" => (
            "Do security updates install by themselves?",
            "Most attacks use flaws that already have a fix. Automatic updates close them quickly.",
        ),
        "SAIT-CORE-04" => (
            "Are the system's built-in protections on?",
            "Secure boot and code-signing checks make it hard for harmful software to hide inside the system.",
        ),
        "SAIT-CORE-05" => (
            "Are AI passwords (API keys) kept out of the environment?",
            "Keys stored in environment variables are easy for other programs, and for AI agents, to read and leak.",
        ),
        "SAIT-CORE-06" => (
            "Can other people on this computer read your AI tool settings?",
            "These files can hold keys and decide what an AI agent may do, so only you should be able to read them.",
        ),
        "SAIT-OVL-01" => (
            "Are local AI model servers private to this computer?",
            "Model servers such as Ollama have no password. If they listen on the network, anyone nearby can use them.",
        ),
        "SAIT-OVL-02" => (
            "Do AI agents still ask before they act?",
            "An agent that runs commands without asking can be tricked by text it reads into doing harm.",
        ),
        "SAIT-OVL-03" => (
            "Are AI agents kept from connecting anywhere they like?",
            "A tricked agent can send your files to any place it can reach. Limits on its connections close most ways out.",
        ),
        "SAIT-UND-01" => (
            "Does OpenSSL support quantum-safe encryption?",
            "Future quantum computers could unlock recorded traffic. Quantum-safe key exchange protects it now.",
        ),
        "SAIT-UND-02" => (
            "Does SSH support quantum-safe encryption?",
            "SSH carries remote logins and file copies; the same future risk applies.",
        ),
        "SAIT-UND-03" => (
            "Is the encryption software officially tested (FIPS)?",
            "Some organizations must use encryption modules that a government lab has validated.",
        ),
        "SAIT-UND-04" => (
            "Does this app's own encryption work correctly?",
            "The app tests the strongest published algorithms (CNSA 2.0) inside itself before you rely on it.",
        ),
        "SAIT-UND-05" => (
            "Does the operating system use quantum-safe encryption for web traffic?",
            "Newer systems protect web traffic against future quantum computers automatically.",
        ),
        "SAIT-SITE-OVL-01" => (
            "Does the website say how AI may use its content?",
            "A robots.txt file can ask AI companies not to train on the site. It is a request, not a lock.",
        ),
        "SAIT-SITE-OVL-02" => (
            "Can people report security problems to the website?",
            "A security.txt file tells researchers who to contact, so problems reach the owner quickly.",
        ),
        "SAIT-SITE-OVL-03" => (
            "Does the website send browser safety settings?",
            "These settings stop other sites from framing the page and stop the browser from guessing file types.",
        ),
        "SAIT-SITE-OVL-04" => (
            "Is the website behind a service that can block harmful bots?",
            "Bot protection is easiest at a content delivery network; without one, the website must do it itself.",
        ),
        "SAIT-SITE-UND-01" => (
            "Does the website use the newest secure connection (TLS 1.3)?",
            "TLS 1.3 removes older, weaker options.",
        ),
        "SAIT-SITE-UND-02" => (
            "Is the website's connection quantum-safe?",
            "Hybrid ML-KEM key exchange protects today's traffic from being unlocked later.",
        ),
        _ => return None,
    })
}

/// Short definitions of the terms the interface uses.
pub const GLOSSARY: &[(&str, &str)] = &[
    (
        "Abductive reasoning",
        "Working back from signs to the explanation that fits them best, as a doctor does. It stays open until the other explanations are ruled out.",
    ),
    (
        "AI agent",
        "An AI program that can take actions, such as running commands or sending messages, not just answer questions.",
    ),
    (
        "API key",
        "A secret string that lets a program use an online service. Treat it like a password.",
    ),
    (
        "Bot",
        "A program that visits websites automatically. Some are helpful (search engines), some are not.",
    ),
    (
        "CNSA 2.0",
        "The U.S. National Security Agency's list of the algorithms to use for the most sensitive systems, including quantum-safe ones.",
    ),
    (
        "Control",
        "One security requirement, such as \"encrypt the disk\". The catalogue has 39.",
    ),
    (
        "Core",
        "The middle layer of the model: everyday security for any system that uses AI.",
    ),
    (
        "Deductive reasoning",
        "Working from starting facts to what must follow, as in a proof. If one starting fact is wrong, the conclusion is no longer safe.",
    ),
    (
        "FIPS 140-3",
        "A U.S. and Canadian government test of encryption software.",
    ),
    (
        "Hybrid key exchange",
        "Combining a classical and a quantum-safe method, so the connection stays safe if either one is broken.",
    ),
    (
        "Inductive reasoning",
        "Working from the cases seen so far to what is likely next, as a weather forecast does. New cases can change the answer.",
    ),
    (
        "MCP",
        "Model Context Protocol: a standard way to connect AI agents to tools and data.",
    ),
    (
        "ML-KEM",
        "A quantum-safe way for two computers to agree on a secret key (FIPS 203).",
    ),
    (
        "Overlay",
        "The outer layer: protection against harmful bots and against tricks aimed at AI models.",
    ),
    (
        "Prompt injection",
        "Hidden or disguised instructions in text an AI reads, meant to make it disobey its user.",
    ),
    (
        "Proxy",
        "A program that makes connections for other programs. It can refuse every address that is not on its list.",
    ),
    (
        "robots.txt",
        "A file on a website that tells automated visitors what they may do.",
    ),
    (
        "TLS",
        "The encryption that protects web traffic (the padlock in the browser).",
    ),
    (
        "Underlay",
        "The bottom layer: the encryption and mathematics everything else relies on.",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_check_has_a_plain_explanation() {
        for c in secure_ai_theory::checks::CHECKS {
            assert!(explain(c.id).is_some(), "{} has no plain explanation", c.id);
        }
        for c in secure_ai_theory::site::SITE_CHECKS {
            assert!(explain(c.id).is_some(), "{} has no plain explanation", c.id);
        }
    }

    #[test]
    fn plain_sentences_stay_short() {
        // Plain-language guidance: aim for sentences of about 20 words or fewer.
        for c in secure_ai_theory::checks::CHECKS
            .iter()
            .map(|c| c.id)
            .chain(secure_ai_theory::site::SITE_CHECKS.iter().map(|c| c.id))
        {
            let (q, why) = explain(c).unwrap_or_default();
            for sentence in why.split(". ").chain([q]) {
                let words = sentence.split_whitespace().count();
                assert!(words <= 22, "{c}: {words} words: {sentence}");
            }
        }
    }
}
