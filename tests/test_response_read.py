import gzip
import unittest
from io import BytesIO

import requests
from urllib3.response import HTTPResponse

from tos.exceptions import TosClientError
from tos.http import Response
from tos.models2 import GetObjectOutput


def object_body(data, encoding=None, length=None):
    response = requests.Response()
    response.status_code = 200
    response.headers['Content-Length'] = str(len(data) if length is None else length)
    if encoding:
        response.headers['Content-Encoding'] = encoding
    # Let the SDK validate the advertised length independently of urllib3.
    headers = {'Content-Encoding': encoding} if encoding else {}
    response.raw = HTTPResponse(body=BytesIO(data), headers=headers, preload_content=False)
    return GetObjectOutput(Response(response))


class TestResponseRead(unittest.TestCase):
    def test_read_prefix_then_remainder(self):
        for encoding, data in [(None, b'abcdef'), ('gzip', gzip.compress(b'abcdef'))]:
            with self.subTest(encoding=encoding):
                body = object_body(data, encoding)
                self.assertEqual(body.read(2), data[:2])
                self.assertEqual(body.read(), data[2:])
                self.assertEqual(body.read(), b'')

    def test_read_all_after_last_sized_read(self):
        body = object_body(b'abc')
        self.assertEqual(body.read(3), b'abc')
        self.assertEqual(body.read(), b'')

    def test_incomplete_remainder_still_raises(self):
        body = object_body(b'abc', length=5)
        self.assertEqual(body.read(1), b'a')
        with self.assertRaises(TosClientError):
            body.read()
