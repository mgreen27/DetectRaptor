#!/usr/bin/python3
"""
DetectRaptor functions

"""

import sys
import re
import os
import yaml
import hashlib
import json


def record_source(url, data):
    """A weekly stage keeps only a digest of each original HTTP response."""
    if log := os.environ.get("DETECTRAPTOR_SOURCE_LOG"):
        with open(log, "a", encoding="utf-8") as stream:
            print(json.dumps([url.rsplit("/", 1)[-1], hashlib.sha256(data).hexdigest()]), file=stream)


def download_feed(url, timeout=60):
    """Feed generators require a complete response, including on HTTP success."""
    import requests
    response = requests.get(url, timeout=timeout)
    response.raise_for_status()
    if response.status_code != 200:
        raise ValueError(f"Incomplete feed response (HTTP {response.status_code})")
    record_source(url, response.content)
    return response


def build_vql2(lookup_table,template,output_path):

    vql = (template % dict(
        ioc=''.join(["        " + x for x in lookup_table])
      ))

    name = yaml.load(vql, Loader=yaml.BaseLoader)['name']
    output_path = output_path +  name.split('.')[-1] + '.yaml'
    
    print('\tWriting to: ' + output_path)

    with open(output_path, 'w') as outfile:
      outfile.write(vql)

    print('\tSHA1: ' + shasum(output_path))
    print(dict(
        ioc=''.join(["        " + x for x in lookup_table])
      ))


def build_vql(inserted,template,output_path):
    template_start = template.split('%splitme%')[0]
    template_end = template.split('%splitme%')[1]

    vql = "{}{}{}".format(template_start,inserted,template_end)

    name = yaml.load(vql, Loader=yaml.BaseLoader)['name']
    output_path = output_path +  name.split('.')[-1] + '.yaml'
    
    print('\tWriting to: ' + output_path)

    with open(output_path, 'w') as outfile:
      outfile.write(vql)

    print('\tSHA1: ' + shasum(output_path))


def shasum(filename):
    h  = hashlib.sha1()
    b  = bytearray(128*1024)
    mv = memoryview(b)
    with open(filename, 'rb', buffering=0) as f:
        while n := f.readinto(mv):
            h.update(mv[:n])
    return h.hexdigest()

def sha256sum(filename):
    h = hashlib.sha256()
    b = bytearray(128 * 1024)
    mv = memoryview(b)
    with open(filename, 'rb', buffering=0) as f:
        while n := f.readinto(mv):
            h.update(mv[:n])
    return h.hexdigest()
