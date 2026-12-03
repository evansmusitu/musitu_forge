from __future__ import annotations

MAX_JSON_NESTING_DEPTH = 64
_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")


def _validate_json_surrogate_escapes(raw: bytes) -> None:
    """Reject unpaired UTF-16 surrogate escapes before JSON decoding."""
    index = 0
    in_string = False
    size = len(raw)
    while index < size:
        byte = raw[index]
        if not in_string:
            if byte == 0x22:  # double quote
                in_string = True
            index += 1
            continue
        if byte == 0x22:
            in_string = False
            index += 1
            continue
        if byte != 0x5C:  # backslash
            index += 1
            continue
        if index + 1 >= size:
            return  # the JSON decoder will reject the incomplete escape
        escape = raw[index + 1]
        if escape != 0x75:  # u
            index += 2
            continue
        if index + 5 >= size:
            return  # the JSON decoder will reject the incomplete escape
        digits = raw[index + 2 : index + 6]
        if any(digit not in _HEX_DIGITS for digit in digits):
            index += 2
            continue  # the JSON decoder owns malformed hex syntax
        code_unit = int(digits.decode("ascii"), 16)
        if 0xDC00 <= code_unit <= 0xDFFF:
            raise ValueError("request_json_unicode_invalid")
        if not 0xD800 <= code_unit <= 0xDBFF:
            index += 6
            continue

        pair = index + 6
        if pair + 5 >= size or raw[pair : pair + 2] != b"\\u":
            raise ValueError("request_json_unicode_invalid")
        low_digits = raw[pair + 2 : pair + 6]
        if any(digit not in _HEX_DIGITS for digit in low_digits):
            raise ValueError("request_json_unicode_invalid")
        low_unit = int(low_digits.decode("ascii"), 16)
        if not 0xDC00 <= low_unit <= 0xDFFF:
            raise ValueError("request_json_unicode_invalid")
        index = pair + 6


def validate_json_nesting(raw: bytes) -> None:
    """Reject unsafe JSON text before recursive decoding.

    The existing call sites use this as the pre-decode JSON policy gate, so it
    enforces both the nesting bound and valid UTF-16 surrogate escape pairing.
    """
    _validate_json_surrogate_escapes(raw)
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # double quote
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):  # { [
            depth += 1
            if depth > MAX_JSON_NESTING_DEPTH:
                raise ValueError("request_json_nesting_too_deep")
        elif byte in (0x7D, 0x5D) and depth:  # } ]
            depth -= 1
