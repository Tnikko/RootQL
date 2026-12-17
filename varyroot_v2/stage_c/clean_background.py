"""Synthetic safe idioms for Stage C breadth control; no defect labels."""
import hashlib
import json

_C = (
'''#include <stddef.h>
int bg_c11_01_fn(const int *p) {
    if (p == NULL) return 0;
    int value = *p;
    return value + 1;
}
''',
'''#include <stddef.h>
int bg_c11_02_fn(const int *a, size_t n, size_t i) {
    if (a == NULL) return 0;
    if (i >= n) return 0;
    int value = a[i];
    return value;
}
''',
'''#include <stddef.h>
int bg_c11_03_fn(const int *a, size_t n) {
    if (a == NULL) return 0;
    int sum = 0;
    for (size_t i = 0; i < n; ++i) {
        sum += a[i];
    }
    return sum;
}
''',
'''#include <limits.h>
int bg_c11_04_fn(int a, int b, int *out) {
    if (out == 0 || b == 0) return 0;
    if (a == INT_MIN && b == -1) return 0;
    *out = a / b;
    return 1;
}
''',
'''#include <stdint.h>
#include <stdlib.h>
void *bg_c11_05_fn(size_t count, size_t width) {
    if (width == 0 || count > SIZE_MAX / width) return NULL;
    size_t bytes = count * width;
    void *result = malloc(bytes);
    return result;
}
''',
'''#include <stdlib.h>
int bg_c11_06_fn(size_t n) {
    int *p = malloc(n * sizeof *p);
    if (p == NULL) return 0;
    p[0] = 1;
    free(p);
    p = NULL;
    return p == NULL;
}
''',
'''#include <stddef.h>
int bg_c11_07_fn(int flag, int *left, int *right) {
    int *selected = NULL;
    if (flag) selected = left;
    else selected = right;
    if (selected == NULL) return 0;
    return *selected;
}
''',
'''#include <string.h>
#include <stddef.h>
int bg_c11_08_fn(char *dst, size_t cap, const char *src, size_t n) {
    if (dst == NULL || src == NULL) return 0;
    if (n > cap) return 0;
    memcpy(dst, src, n);
    return 1;
}
''',
'''#include <stddef.h>
int bg_c11_09_fn(int *base, size_t count, size_t offset) {
    if (base == NULL || offset >= count) return 0;
    int *cursor = base + offset;
    if (cursor == NULL) return 0;
    *cursor = 7;
    return *cursor;
}
''',
'''#include <stdio.h>
int bg_c11_10_fn(char *dst, size_t cap, int value) {
    if (dst == NULL || cap == 0) return 0;
    int written = snprintf(dst, cap, "value=%d", value);
    if (written < 0) return 0;
    return (size_t)written < cap;
}
''',
'''#include <stddef.h>
int bg_c11_11_fn(size_t total, size_t used, size_t *remaining) {
    if (remaining == NULL) return 0;
    if (used > total) return 0;
    *remaining = total - used;
    return 1;
}
''',
'''#include <stddef.h>
struct bg_c11_12_record { const int *value; };
int bg_c11_12_fn(const struct bg_c11_12_record *rec) {
    if (rec == NULL) return 0;
    if (rec->value == NULL) return 0;
    int answer = *rec->value;
    return answer;
}
''',
)
_CPP = (
'''#include <memory>
int bg_cpp17_01_fn(const std::unique_ptr<int>& p) {
    if (!p) return 0;
    int value = *p;
    return value;
}
''',
'''#include <memory>
int bg_cpp17_02_fn(std::unique_ptr<int> p) {
    if (!p) return 0;
    auto owner = std::move(p);
    if (!owner) return 0;
    int value = *owner;
    return value;
}
''',
'''#include <vector>
int bg_cpp17_03_fn(std::vector<int>& items) {
    items.reserve(items.size() + 1);
    if (items.empty()) return 0;
    const int *data = items.data();
    return data[0];
}
''',
'''#include <vector>
int bg_cpp17_04_fn(std::vector<int>& items, int value) {
    items.push_back(value);
    const int *current = items.data();
    if (items.empty()) return 0;
    return current[items.size() - 1];
}
''',
'''#include <string>
#include <string_view>
std::size_t bg_cpp17_05_fn(const std::string& owned) {
    std::string_view view(owned);
    if (view.empty()) return 0;
    return view.size();
}
''',
'''#include <array>
int bg_cpp17_06_fn(const std::array<int, 4>& items, std::size_t index) {
    if (index >= items.size()) return 0;
    int value = items[index];
    return value;
}
''',
'''#include <optional>
int bg_cpp17_07_fn(const std::optional<int>& value) {
    if (!value.has_value()) return 0;
    int answer = *value;
    return answer;
}
''',
'''#include <vector>
int bg_cpp17_08_fn(std::vector<int>& items, int value) {
    if (items.size() >= items.capacity()) return 0;
    items.push_back(value);
    return items.back();
}
''',
'''struct bg_cpp17_09_box {
    int value;
    int divide(int divisor) const {
        if (divisor == 0) return 0;
        if (value == (-2147483647 - 1) && divisor == -1) return 0;
        return value / divisor;
    }
};
int bg_cpp17_09_fn(const bg_cpp17_09_box& box, int b) {
    return box.divide(b);
}
''',
'''#include <memory>
int bg_cpp17_10_fn(const std::shared_ptr<int>& p) {
    if (!p) return 0;
    int value = *p;
    return value;
}
''',
'''#include <string>
std::string bg_cpp17_11_fn(const std::string& input, std::size_t pos) {
    if (pos > input.size()) return {};
    std::string slice = input.substr(pos);
    return slice;
}
''',
'''#include <vector>
int bg_cpp17_12_fn(const std::vector<int>& items) {
    int sum = 0;
    for (const int& item : items) {
        sum += item;
    }
    return sum;
}
''',
)


def _normalize(source):
    return ' '.join(source.split())


def get_clean_background_cases(language, std=None):
    if language in ('c', 'c11'):
        language, standard, ext, sources, prefix = 'c', 'c11', '.c', _C, 'bg_c11'
    elif language in ('c++', 'c++17'):
        language, standard, ext, sources, prefix = 'c++', 'c++17', '.cpp', _CPP, 'bg_cpp17'
    else:
        raise ValueError('unsupported_language')
    if std is not None and std != standard:
        raise ValueError('unsupported_language_standard')
    return [{'id':f'{prefix}_{i:02d}', 'filename':f'{prefix}_{i:02d}{ext}',
             'function_name':f'{prefix}_{i:02d}_fn', 'language':language, 'std':standard,
             'provenance':'synthetic_stage_c_clean_background_v1', 'source':source,
             'source_sha256':hashlib.sha256(source.encode('utf-8')).hexdigest()}
            for i,source in enumerate(sources,1)]


def clean_background_manifest_sha256(language, std=None):
    cases=get_clean_background_cases(language,std)
    manifest=[{key:case[key] for key in ('id','filename','function_name','language','std','provenance','source_sha256')}
              for case in cases]
    return hashlib.sha256(json.dumps(manifest,sort_keys=True,separators=(',',':')).encode('utf-8')).hexdigest()


def check_background_disjoint_from_corpus(background_cases, external_sources_by_id):
    background={hashlib.sha256(_normalize(case['source']).encode('utf-8')).hexdigest() for case in background_cases}
    external={hashlib.sha256(_normalize(source).encode('utf-8')).hexdigest() for source in external_sources_by_id.values()}
    if background & external:
        raise ValueError('clean_background_overlap_detected')
