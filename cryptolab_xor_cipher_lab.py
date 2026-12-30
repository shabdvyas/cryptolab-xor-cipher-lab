"""XOR cipher lab: repeating-key XOR, hex/Base64 views, single-byte break.

Educational only -- repeating-key XOR is trivially broken in practice.
"""
import base64
from collections import Counter


def xor_bytes(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("key must not be empty")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def encrypt(text: str, key: str) -> bytes:
    return xor_bytes(text.encode(), key.encode())


def decrypt(ciphertext: bytes, key: str) -> str:
    return xor_bytes(ciphertext, key.encode()).decode()


def score_english(data: bytes) -> float:
    """Higher is more English-like: reward common letters and spaces."""
    weights = {ord(' '): 13, ord('e'): 12, ord('t'): 9, ord('a'): 8,
               ord('o'): 7, ord('i'): 7, ord('n'): 6, ord('s'): 6}
    score = 0.0
    for b in data:
        if b in weights:
            score += weights[b]
        elif 32 <= b < 127:
            score += 1
        else:
            score -= 10
    return score


def break_single_byte(ciphertext: bytes) -> list[tuple[int, bytes, float]]:
    candidates = []
    for key_byte in range(256):
        plain = xor_bytes(ciphertext, bytes([key_byte]))
        candidates.append((key_byte, plain, score_english(plain)))
    return sorted(candidates, key=lambda item: item[2], reverse=True)


def hamming_distance(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count('1') for x, y in zip(a, b))


def demo() -> None:
    message = "XOR is its own inverse: applying it twice restores the data."
    key = "s3cret!"
    ciphertext = encrypt(message, key)
    print("=== XOR Cipher Lab ===")
    print(f"Plaintext : {message}")
    print(f"Key       : {key}")
    print(f"Hex       : {ciphertext.hex()}")
    print(f"Base64    : {base64.b64encode(ciphertext).decode()}")
    print(f"Decrypted : {decrypt(ciphertext, key)}")
    assert decrypt(ciphertext, key) == message

    secret = b"the treasure is buried under the third oak tree by the lake"
    hidden = xor_bytes(secret, b"K")
    print("\nBreaking single-byte XOR (key byte = 'K' = 75):")
    for rank, (kb, plain, score) in enumerate(break_single_byte(hidden)[:3], 1):
        print(f"  #{rank} key={kb:3d} ({chr(kb)!r}) score={score:6.0f}  {plain.decode(errors='replace')}")
    assert break_single_byte(hidden)[0][1] == secret
    print(f"\nHamming distance 'this is a test' vs 'wokka wokka!!!': "
          f"{hamming_distance(b'this is a test', b'wokka wokka!!!')} (known answer: 37)")
    assert hamming_distance(b'this is a test', b'wokka wokka!!!') == 37
    print("Round-trip and single-byte break verified.")


if __name__ == "__main__":
    demo()
