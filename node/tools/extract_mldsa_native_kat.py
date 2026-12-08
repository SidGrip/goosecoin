#!/usr/bin/env python3
"""Turn mldsa-native's own ML-DSA-44 known answer (test/test_vectors/expected_test_vectors.h) into JSON.

    python3 node/tools/extract_mldsa_native_kat.py node/vendor/mldsa-native > .../mldsa44_native_kat.json

In the C test the seed and the signing randomness are both `test_vector_rnd`.
"""
import json
import re
import sys

text = open(sys.argv[1] + "/test/test_vectors/expected_test_vectors.h").read()
head, rest = text.split("#if MLD_CONFIG_PARAMETER_SET == 44", 1)
block44 = rest.split("#elif MLD_CONFIG_PARAMETER_SET == 65", 1)[0]


def arr(src, name):
    m = re.search(r"static const uint8_t %s\[\d+\] = \{(.*?)\};" % name, src, re.S)
    return bytes(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]{2}", m.group(1))).hex()


def macro(name):
    return re.search(r'#define %s[\\\s]+"([^"]*)"' % name, head).group(1)


rnd = arr(head, "test_vector_rnd")
json.dump({"source": "mldsa-native test/test_vectors/expected_test_vectors.h, ML-DSA-44",
           "seed": rnd, "rnd": rnd, "message": macro("TEST_VECTOR_MSG").encode().hex(),
           "context": macro("TEST_VECTOR_CTX").encode().hex(),
           "pk": arr(block44, "test_vector_pk"), "sk": arr(block44, "test_vector_sk"),
           "sig": arr(block44, "test_vector_sig")}, sys.stdout, separators=(",", ":"))
print()
