"""Base58 encoding, in the alphabet Solana uses for public keys.

This lived in the token pass until that pass was removed. Two things that have
nothing to do with tokens still need it -- the negative controls derive their
deterministic pubkeys from a hash, and so does one ground-truth test -- so it
moved here rather than leaving with the pass that happened to house it.
"""

from __future__ import annotations

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58_encode(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    digits = ""
    while number:
        number, remainder = divmod(number, 58)
        digits = _B58_ALPHABET[remainder] + digits
    leading = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading + digits


__all__ = ["base58_encode"]
