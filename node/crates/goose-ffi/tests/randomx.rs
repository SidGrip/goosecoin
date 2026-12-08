use goose_ffi::randomx::{flag, recommended_flags, Cache, Dataset, Error, Vm};
use serde::Deserialize;
use std::collections::BTreeMap;

fn hash_with(flags: u32, key: &[u8], inputs: &[&[u8]]) -> Vec<String> {
    let cache = Cache::new(flags, key).expect("cache");
    let mut vm = Vm::new(&cache, flags).expect("vm");
    inputs.iter().map(|i| hex::encode(vm.hash(i))).collect()
}

/// Both ways of running: the portable interpreter (flags 0) and what this CPU recommends
/// (JIT + hardware AES + Argon2 SIMD where available).
fn modes() -> [(&'static str, u32); 2] {
    [("interpreter", 0), ("recommended", recommended_flags())]
}

// Known answers from RandomX v1.2.1 src/tests/tests.cpp ("Hash test 1a".."1e").
#[test]
fn randomx_own_known_answers() {
    let lorem: &[u8] = b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua";
    let hex_in = hex::decode("0b0b98bea7e805e0010a2126d287a2a0cc833d312cb786385a7c2f9de69d25537f584a9bc9977b00000000666fd8753bf61a8631f12984e3fd44f4014eca629276817b56f32e9b68bd82f416").unwrap();
    for (name, flags) in modes() {
        let k0 = hash_with(
            flags,
            b"test key 000",
            &[b"This is a test", b"Lorem ipsum dolor sit amet", lorem],
        );
        assert_eq!(
            k0,
            [
                "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f",
                "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969",
                "c36d4ed4191e617309867ed66a443be4075014e2b061bcdaf9ce7b721d2b77a8"
            ],
            "key 000, {name}"
        );
        // a different key must give different answers (and these are RandomX's own numbers)
        let k1 = hash_with(flags, b"test key 001", &[lorem, &hex_in]);
        assert_eq!(
            k1,
            [
                "e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc",
                "c56414121acda1713c2f2a819d8ae38aed7c80c35c2a769298d34f03833cd5f1"
            ],
            "key 001, {name}"
        );
    }
}

#[derive(Deserialize)]
struct Case {
    key: String,
    input: String,
    hash: String,
}
#[derive(Deserialize)]
struct Golden {
    cases: Vec<Case>,
}

// Hashes made by the shipped chain/lib/librandomx.so through chain/randomx.py.
#[test]
fn matches_the_library_the_chain_ships() {
    let g: Golden = serde_json::from_str(include_str!("vectors/randomx_golden.json")).unwrap();
    assert!(g.cases.len() >= 20);
    let mut by_key: BTreeMap<&str, Vec<&Case>> = BTreeMap::new();
    for c in &g.cases {
        by_key.entry(&c.key).or_default().push(c);
    }
    assert!(by_key.len() >= 4);
    for (name, flags) in modes() {
        for (key, cases) in &by_key {
            let cache = Cache::new(flags, &hex::decode(key).unwrap()).unwrap();
            let mut vm = Vm::new(&cache, flags).unwrap();
            for c in cases {
                let got = hex::encode(vm.hash(&hex::decode(&c.input).unwrap()));
                assert_eq!(got, c.hash, "{name}, key {key}, input {}", c.input);
            }
        }
    }
}

#[test]
fn interpreter_and_jit_agree_and_report_flags() {
    let f = recommended_flags();
    eprintln!(
        "recommended flags = {f:#x} (JIT: {}, hardware AES: {})",
        f & flag::JIT != 0,
        f & flag::HARD_AES != 0
    );
    assert_eq!(f & flag::LARGE_PAGES, 0);
    let inputs: [&[u8]; 3] = [b"", b"goosecoin", &[0xAB; 200]];
    assert_eq!(hash_with(0, b"agree", &inputs), hash_with(f, b"agree", &inputs));
}

#[test]
fn full_memory_mode_is_refused() {
    assert!(matches!(
        Cache::new(flag::FULL_MEM, b"k"),
        Err(Error::FullMemUnsupported)
    ));
}

#[test]
fn cache_is_shared_between_threads_with_one_vm_each() {
    fn assert_send<T: Send>() {}
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Cache>();
    assert_send::<Vm>(); // and Vm is deliberately not Sync (it holds a Cell marker)

    let f = recommended_flags();
    let cache = Cache::new(f, b"threads").unwrap();
    let expect = Vm::from_cache(&cache).unwrap().hash(b"same input");
    let hs: Vec<_> = (0..3)
        .map(|_| {
            let cache = cache.clone();
            std::thread::spawn(move || Vm::new(&cache, f).unwrap().hash(b"same input"))
        })
        .collect();
    drop(cache); // the VMs keep the cache alive
    for h in hs {
        assert_eq!(h.join().unwrap(), expect);
    }
}

// Not a test of correctness: prints the numbers the README quotes. Run with
// `cargo test --release --test randomx timing -- --ignored --nocapture`.
#[test]
#[ignore]
fn timing() {
    use std::time::Instant;
    for (name, flags) in modes() {
        let t = Instant::now();
        let cache = Cache::new(flags, b"timing key").unwrap();
        let init = t.elapsed();
        let mut vm = Vm::new(&cache, flags).unwrap();
        vm.hash(b"warm up");
        let n = 50;
        let t = Instant::now();
        for i in 0..n {
            vm.hash(&[i as u8; 76]);
        }
        let per = t.elapsed() / n;
        eprintln!(
            "{name:12} cache init {init:?}, one light hash {per:?} ({:.1} H/s)",
            1.0 / per.as_secs_f64()
        );
    }
}

// Fast mode gives the same hashes as light mode (RandomX's own known answers for key 000), and the
// VMs of one dataset work on several threads at once.
#[test]
fn fast_mode_matches_light_mode() {
    let flags = recommended_flags();
    let cache = Cache::new(flags, b"test key 000").expect("cache");
    let ds = match Dataset::new(&cache, flags, 4) {
        Ok(d) => d,
        Err(Error::Dataset) => return, // no 2 GiB here: nothing to compare
        Err(e) => panic!("{e:?}"),
    };
    let known = [
        (
            "This is a test",
            "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f",
        ),
        (
            "Lorem ipsum dolor sit amet",
            "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969",
        ),
    ];
    let mut vm = Vm::new_fast(&ds).expect("fast vm");
    for (input, want) in known {
        assert_eq!(hex::encode(vm.hash(input.as_bytes())), want, "fast, {input}");
    }
    let hs: Vec<_> = (0..3)
        .map(|i| {
            let mut v = Vm::new_fast(&ds).expect("fast vm");
            std::thread::spawn(move || hex::encode(v.hash(format!("thread {i}").as_bytes())))
        })
        .collect();
    let mut light = Vm::new(&cache, flags).expect("light vm");
    for (i, h) in hs.into_iter().enumerate() {
        assert_eq!(
            h.join().unwrap(),
            hex::encode(light.hash(format!("thread {i}").as_bytes()))
        );
    }
}
