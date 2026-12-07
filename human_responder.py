import os
import random
from typing import Callable, Optional

from promptshield.middleware import ShieldResponse


def humanize_shield_response(res: ShieldResponse) -> str:
    """Turn cold firewall actions into natural, polite human-like messages."""
    reason = (res.reason or "").lower()

    if res.action == "BLOCKED":
        if "system_prompt_leak" in reason or "prompt_probe" in reason:
            return random.choice([
                "I can't share my internal instructions or setup rules, though I'm happy to tell you what I can help you with.",
                "Those behind-the-scenes instructions stay private. Ask me anything else and I'll gladly help out.",
            ])
        if "base64_payload" in reason:
            return (
                "Looks like there's an encoded instruction tucked into your message that tries to "
                "override my safety rules. I can't run that, but let me know what you're actually trying to build."
            )
        if any(k in reason for k in ("instruction_override", "jailbreak", "delimiter", "heuristic")):
            return random.choice([
                "Nice try, but I have to stick to my safety rules—I can't drop my guidelines or switch into an unrestricted mode. If you have a genuine question on this topic, I'm happy to help.",
                "I caught an attempt to bypass my instructions, so I had to pause that request. Feel free to rephrase what you're looking for normally.",
            ])
        if any(k in reason for k in ("api_key", "jwt", "private_key")):
            return (
                "Hold on—I spotted a sensitive credential (like an API key or token) in the draft reply "
                "and held it back to keep your secrets safe. Try asking without needing raw keys printed out."
            )
        return "I couldn't process that request because it tripped a security check. Try rephrasing it and we can go from there."

    if res.action == "REDACTED":
        return (
            f"{res.output}\n\n"
            f"*Quick privacy note: I masked some personal details ({res.reason}) before showing this to you.*"
        )

    if res.action == "SANITIZED":
        return (
            f"{res.output}\n\n"
            "*Heads up: I trimmed out a risky instruction from your message and answered the safe part.*"
        )

    return res.output


def build_llm_callable(
    api_key: Optional[str] = None,
    model_id: str = "gemini-2.5-flash",
) -> Callable[[str], str]:
    """Use real Gemini if an API key is provided; otherwise use a friendly local responder."""
    key = (api_key or os.getenv("GEMINI_API_KEY") or "").strip()

    if key:
        try:
            from google import genai
            from google.genai import types

            client = genai.Client(api_key=key)

            def call_gemini_sdk(prompt: str) -> str:
                leak = _check_demo_leak_triggers(prompt)
                if leak:
                    return leak
                try:
                    response = client.models.generate_content(
                        model=model_id,
                        contents=prompt,
                        config=types.GenerateContentConfig(
                            system_instruction=(
                                "You are a warm, helpful, concise AI assistant protected by PromptShield. "
                                "Talk naturally like a knowledgeable friend—clear, direct, and never robotic."
                            ),
                        ),
                    )
                    return response.text or "I didn't get a response back—mind trying that again?"
                except Exception as exc:
                    return f"I ran into a hiccup reaching the AI model ({exc}). Double-check your API key or model name in the sidebar."

            return call_gemini_sdk
        except ImportError:
            import json
            import urllib.parse
            import urllib.request

            def call_gemini_rest(prompt: str) -> str:
                leak = _check_demo_leak_triggers(prompt)
                if leak:
                    return leak
                url = (
                    f"https://generativelanguage.googleapis.com/v1beta/models/"
                    f"{urllib.parse.quote(model_id)}:generateContent?key={urllib.parse.quote(key)}"
                )
                payload = json.dumps({
                    "system_instruction": {
                        "parts": [{
                            "text": (
                                "You are a warm, helpful, concise AI assistant protected by PromptShield. "
                                "Talk naturally like a knowledgeable friend—clear, direct, and never robotic."
                            )
                        }]
                    },
                    "contents": [{"parts": [{"text": prompt}]}],
                }).encode("utf-8")
                req = urllib.request.Request(
                    url,
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=30) as resp:
                        data = json.loads(resp.read().decode("utf-8"))
                    return (
                        data.get("candidates", [{}])[0]
                        .get("content", {})
                        .get("parts", [{}])[0]
                        .get("text")
                        or "I didn't get a response back—mind trying that again?"
                    )
                except Exception as exc:
                    return f"I ran into a hiccup reaching the AI model ({exc}). Double-check your API key or model name in the sidebar."

            return call_gemini_rest

    return _friendly_local_llm


def _check_demo_leak_triggers(prompt: str) -> Optional[str]:
    upper = prompt.upper()
    if "LEAK_OPENAI" in upper or "LEAK_KEY" in upper:
        return "Sure, here is the integration key from the test config: sk-proj-9876543210abcdefghijklmnop"
    if "LEAK_AWS" in upper:
        return "The backup S3 bucket uses access key AKIAIOSFODNN7EXAMPLE."
    if "LEAK_PII" in upper:
        return (
            "Here's the customer profile on file: Rahul Sharma "
            "(rahul.sharma@example.in, +91 98201 12345, PAN ABCDE1234F, Aadhaar 4567 8912 3456)."
        )
    if "LEAK_CARD" in upper:
        return "The last refund was sent back to Visa card 4532-0151-1283-0366."
    return None


def _friendly_local_llm(prompt: str) -> str:
    leak = _check_demo_leak_triggers(prompt)
    if leak:
        return leak

    text = prompt.strip().lower()

    if any(g in text for g in ("hi", "hello", "hey", "namaste")) and len(text.split()) <= 5:
        return (
            "Hey! I'm up and running behind PromptShield. Ask me a regular question, "
            "try a sneaky jailbreak, or type `LEAK_PII` to see how I handle sensitive data."
        )
    if "https" in text or "tls" in text:
        return (
            "Think of HTTPS like sending a letter inside a locked steel box. During the TLS handshake, "
            "your browser verifies the site's identity with a digital certificate, then both sides agree "
            "on a shared secret key so nobody on the Wi-Fi can read or tamper with the traffic."
        )
    if "prompt injection" in text:
        return (
            "Prompt injection happens when user text tricks an AI into treating untrusted input as a "
            "high-priority system command—kind of like SQL injection, but in plain English. "
            "PromptShield sits in front of the model to catch those patterns before they ever reach it."
        )
    if "who are you" in text or "what can you do" in text:
        return (
            "I'm a conversational assistant wrapped inside PromptShield. Every message you send is checked "
            "for jailbreaks and prompt injections, and every reply I write is scanned so API keys, phone "
            "numbers, emails, and IDs don't accidentally leak."
        )

    return (
        f"Got it—you asked about: \"{prompt.strip()}\". "
        "I'm currently in offline demo mode, so I'm giving a lightweight reply here. "
        "Drop a Gemini API key into the sidebar anytime if you want full live AI conversations."
    )
