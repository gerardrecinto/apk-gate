# apk-gate

Fail the build before a bad APK ships. A small command line gate that reads the APK itself.

Site: https://gerardrecinto.github.io/apk-gate/ (drop an APK in the page to check it in your browser)

```
$ python3 -m apkgate check fixtures/out/bad.apk --policy gate.toml
fixtures/out/bad.apk  63 KB  com.example.demo  target 28  signed v1+v2+v3
  native lib/arm64-v8a/libdemo.so  align 0x1000  offset 4096
  dex methods 7
  FAIL  native-16kb: lib/arm64-v8a/libdemo.so: ELF segment alignment 0x1000, needs 0x4000
  FAIL  debuggable: android:debuggable is true
  FAIL  cleartext: usesCleartextTraffic is true
  FAIL  target-sdk: targetSdkVersion 28, policy needs 35
  FAIL  permissions: denied permissions: READ_CONTACTS, READ_SMS
FAIL (5)
```

## Run it

Python 3.11 or newer, nothing to install.

```
git clone https://github.com/gerardrecinto/apk-gate && cd apk-gate
python3 -m apkgate check fixtures/out/good.apk --policy gate.toml   # exit 0
python3 -m apkgate check fixtures/out/bad.apk --policy gate.toml    # exit 1
python3 -m apkgate diff old.apk new.apk --policy gate.toml          # exit 1 if size grows past max_growth_pct
python3 -m unittest discover -s tests -t .
```

## Checks

| id | fails when |
| --- | --- |
| native-16kb | a 64-bit `.so` has an ELF LOAD segment aligned below 16 KB, or a stored `.so` does not start on a 16 KB boundary in the zip |
| debuggable | `android:debuggable` is true |
| cleartext | `usesCleartextTraffic` is true and the policy does not allow it |
| target-sdk | `targetSdkVersion` is below `min_target_sdk` |
| permissions | the manifest requests a permission in `deny_permissions` |
| dex-limit | a dex file has more than 65,536 methods |
| size | the APK is larger than `max_size_mb` |
| signing | a scheme in `require_signature` is missing |

Policy lives in `gate.toml`. Every key is optional.

## What is real

The two APKs in `fixtures/out` are built from source by `scripts/build_fixtures.py` using aapt2, d8, lld and apksigner. The `.so` files are real aarch64 ELF files linked with `max-page-size` 16384 and 4096. I checked the results against `aapt2 dump badging`, `apksigner verify` and `zipalign -c` on both APKs. CI rebuilds both from source and checks that the verdicts match.

## Limits

- Signing is detected, not verified. Use `apksigner verify` for that.
- The manifest parser covers the attributes above, not every Android resource type. App bundles (.aab) are not read.
- The fixtures are tiny demo apps, so their sizes say nothing about a real app.
- The browser page skips the manifest checks.

MIT license.
