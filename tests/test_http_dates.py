from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

import pytest

from tos.client import TosClient
from tos.clientv2 import (_get_object_headers, _get_object_params,
                          _get_set_object_meta_headers, _get_upload_part_copy_headers)


@pytest.mark.parametrize("value, expected", [
    (datetime(2024, 3, 1, 0, 15, tzinfo=timezone(timedelta(hours=5, minutes=30))),
     "Thu, 29 Feb 2024 18:45:00 GMT"),
    (datetime(2024, 12, 31, 22, 30, tzinfo=timezone(timedelta(hours=-4))),
     "Wed, 01 Jan 2025 02:30:00 GMT"),
    (datetime(2024, 1, 1, 12, 30, 5, 123456), "Mon, 01 Jan 2024 12:30:05 GMT"),
    (datetime(2024, 1, 1, 12, 30, 5, tzinfo=timezone.utc), "Mon, 01 Jan 2024 12:30:05 GMT"),
])
def test_object_request_http_dates(value, expected):
    headers = _get_object_headers(None, value, None, value, None, None, None, None, None)
    assert headers['If-Modified-Since'] == expected
    assert headers['If-Unmodified-Since'] == expected
    params = _get_object_params(None, None, None, None, None, value, None, None, None, None, False)
    assert params['response-expires'] == expected


def test_copy_and_metadata_headers_represent_the_same_instant():
    value = datetime(2024, 5, 1, 7, tzinfo=timezone(timedelta(hours=8)))
    expected = "Tue, 30 Apr 2024 23:00:00 GMT"
    headers = _get_upload_part_copy_headers("bucket/key", None, value, None, value, None,
                                            None, None, None, None, None, None, None)
    assert headers['x-tos-copy-source-if-modified-since'] == expected
    assert headers['x-tos-copy-source-if-unmodified-since'] == expected
    meta = _get_set_object_meta_headers(False, None, None, None, None, None, value, "key", None, False)
    assert meta['expires'] == expected


def test_legacy_client_formats_conditions_and_expiry_in_gmt():
    value = datetime(2024, 5, 1, 7, tzinfo=timezone(timedelta(hours=8)))
    client = Mock()
    with patch("tos.client.GetObjectResult"), pytest.warns(DeprecationWarning):
        TosClient.get_object(client, "bucket", "key", IfModifiedSince=value, ResponseExpires=value)
    request = client._req.call_args[1]
    assert request['headers']['If-Modified-Since'] == "Tue, 30 Apr 2024 23:00:00 GMT"
    assert request['params']['response-expires'] == "Tue, 30 Apr 2024 23:00:00 GMT"
