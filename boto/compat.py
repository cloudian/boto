# Copyright (c) 2012 Amazon.com, Inc. or its affiliates.  All Rights Reserved
#
# Permission is hereby granted, free of charge, to any person obtaining a
# copy of this software and associated documentation files (the
# "Software"), to deal in the Software without restriction, including
# without limitation the rights to use, copy, modify, merge, publish, dis-
# tribute, sublicense, and/or sell copies of the Software, and to permit
# persons to whom the Software is furnished to do so, subject to the fol-
# lowing conditions:
#
# The above copyright notice and this permission notice shall be included
# in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
# OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABIL-
# ITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
# SHALL THE AUTHOR BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
# WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
# IN THE SOFTWARE.
#
import os

# This allows boto modules to say "from boto.compat import json".  This is
# preferred so that all modules don't have to repeat this idiom.
try:
    import simplejson as json
except ImportError:
    import json


# Switch to use encodebytes, which deprecates encodestring in Python 3
from base64 import encodebytes


# If running in Google App Engine there is no "user" and
# os.path.expanduser() will fail. Attempt to detect this case and use a
# no-op expanduser function in this case.
try:
    os.path.expanduser('~')
    expanduser = os.path.expanduser
except (AttributeError, ImportError):
    # This is probably running on App Engine.
    expanduser = (lambda x: x)

import _thread
import http.client as http_client

# Importing these submodules binds them as attributes of the ``urllib``
# package, so callers doing "from boto.compat import urllib" can then reach
# urllib.parse, urllib.request and friends -- which is what the old
# six.moves.urllib shim provided.
import urllib
import urllib.error
import urllib.parse
import urllib.request
import urllib.response

from configparser import ConfigParser, NoOptionError, NoSectionError
from io import BytesIO, StringIO
from queue import Queue
from urllib.parse import parse_qs, quote, unquote, unquote_plus, urlparse, \
                         urlsplit
from urllib.request import urlopen

# ``filter``, ``map`` and ``zip`` used to be imported from six.moves so that
# Python 2 got the iterator flavours.  They are plain builtins on Python 3,
# but stay re-exported here because modules import them from this module.
filter = filter
map = map
zip = zip

# StandardError was removed in Python 3, so use the base exception type.
StandardError = Exception
long_type = int
unquote_str = unquote_plus
parse_qs_safe = parse_qs

# boto no longer uses six itself, but it is still re-exported here: modules
# outside the actively maintained S3/IAM/STS code paths -- and downstream
# callers -- still do "from boto.compat import six".  Importing the module
# plainly is safe on modern Python; only its "six.moves" import hook, which
# is no longer used above, breaks on Python 3.12+.
from boto.vendored import six
