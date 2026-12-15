"""Independent v2 model/output vectors. No network, production keys or guest execution."""
import base64
import hashlib
import json
from pathlib import Path
import struct
import unittest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


KEY = bytes([2]) * 32
INPUT = bytes([3]) * 32
PREFIX = b'nodekit/generate-output/'


def sha(data):
    return hashlib.sha256(data).digest()


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def wire(value):
    return json.dumps(value, separators=(',', ':')).encode()


def box(label, info):
    return AESGCM(HKDF(hashes.SHA256(), 32, PREFIX + label, info).derive(KEY))


def record(marker, nonce, label, data, aad):
    body = box(label, nonce[:20]).encrypt(nonce[20:], wire(data), aad)
    return bytes([marker]) + nonce + body


def stream_record(marker, nonce, body, previous, index, context, model_hash):
    header = bytes([marker]) + nonce + struct.pack('>QBQ', 42, 0, 0) + model_hash
    aad = context + previous + struct.pack('>I', index) + header
    return header + box(b'stream/v2', header[:21]).encrypt(header[21:33], body, aad)


def vector():
    files = {b'model.safetensors': b'weights', b'config.json': b'{}'}
    inventory = b'celetix:model-files:v1\0' + struct.pack('>I', len(files))
    for path, data in sorted(files.items()):
        inventory += struct.pack('>I', len(path)) + path + struct.pack('>Q', len(data)) + sha(data)
    identity = dict(source='owner/model', revision='a' * 40, digest='sha256:' + sha(inventory).hex())
    model = record(0x31, bytes(range(32)), b'model/v1', identity, INPUT)
    model_hash = sha(model)
    context = sha(PREFIX + b'context/v2\0' + INPUT + model_hash)
    done = dict(finish='stop', usage=None)
    answer = dict(parts=[dict(type='text', text='hello')], **done, created=42)
    unary = record(0x12, bytes(range(32, 64)), b'unary/v2', answer, context)
    text = stream_record(0x23, bytes(range(64, 96)), b'hello', bytes(32), 0, context, model_hash)
    end = stream_record(0x24, bytes(range(96, 128)), wire(done), sha(text), 1, context, model_hash)
    return identity, model, context, unary, text, end


class ModelRecords(unittest.TestCase):
    def test_rust_known_answers(self):
        fixture = Path(__file__).parent / 'support/model_records.rs'
        identity, model, _, unary, text, end = vector()
        rust = fixture.read_text()
        for value in [identity['digest'], encode(model), encode(unary), encode(text), encode(end)]:
            self.assertIn('"' + value + '"', rust)

    def test_model_and_unary_are_bound_to_the_input_and_each_other(self):
        identity, model, context, unary, _, _ = vector()
        for raw, label, aad in [(model, b'model/v1', INPUT), (unary, b'unary/v2', context)]:
            cipher = box(label, raw[1:21])
            opened = json.loads(cipher.decrypt(raw[21:33], raw[33:], aad))
            if raw == model:
                self.assertEqual(opened, identity)
            else:
                self.assertEqual(opened['parts'][0]['text'], 'hello')
                self.assertNotIn('provenance', opened)
            with self.assertRaises(InvalidTag):
                cipher.decrypt(raw[21:33], raw[33:], bytes(32))
            for pos in [1, 21, 33, len(raw) - 1]:
                wrong = bytearray(raw)
                wrong[pos] ^= 1
                with self.assertRaises(InvalidTag):
                    box(label, bytes(wrong[1:21])).decrypt(bytes(wrong[21:33]), bytes(wrong[33:]), aad)
        other = record(0x31, bytes(range(128, 160)), b'model/v1', identity, INPUT)
        swapped = sha(PREFIX + b'context/v2\0' + INPUT + sha(other))
        with self.assertRaises(InvalidTag):
            box(b'unary/v2', unary[1:21]).decrypt(unary[21:33], unary[33:], swapped)

    def test_each_frame_requires_the_exact_model_header_and_previous_record(self):
        identity, model, context, _, text, end = vector()
        swapped = record(0x31, bytes(range(128, 160)), b'model/v1', identity, INPUT)
        for index, (frame, previous) in enumerate(((text, bytes(32)), (end, sha(text)))):
            self.assertEqual(frame[50:82], sha(model))
            aad = context + previous + struct.pack('>I', index) + frame[:82]
            cipher = box(b'stream/v2', frame[:21])
            cipher.decrypt(frame[21:33], frame[82:], aad)
            for offset in [0, 32, 67, 68, 118, 149]:
                wrong = bytearray(aad)
                wrong[offset] ^= 1
                with self.assertRaises(InvalidTag):
                    cipher.decrypt(frame[21:33], frame[82:], bytes(wrong))
            wrong = sha(PREFIX + b'context/v2\0' + INPUT + sha(swapped)) + aad[32:-32] + sha(swapped)
            with self.assertRaises(InvalidTag):
                cipher.decrypt(frame[21:33], frame[82:], wrong)


if __name__ == '__main__':
    unittest.main()
