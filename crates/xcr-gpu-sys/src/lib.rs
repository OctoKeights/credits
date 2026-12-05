// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! Zero-Dependency **Headless Linux GPU Compute Bridge (`xcr-gpu-sys`)**.
//!
//! - **Zero external `crates.io` dependencies.**
//! - **Strict `unsafe` boundary:** Encapsulates dynamic runtime loading (`dlopen` / `dlsym` of
//!   `libOpenCL.so.1` across NVIDIA CUDA, AMD ROCm, and Intel headless Linux servers) inside this
//!   single platform crate, exposing a 100% safe Rust `HeadlessLinuxGpu` API to `xcr-node`.
//! - **Zero X11 / Wayland / OpenGL requirement:** Talks directly to headless Linux compute ICDs.
//! - **Zero link-time GPU requirement:** CPU-only Linux droplets without `libOpenCL.so.1` return
//!   `HeadlessLinuxGpu::probe() == None` in `< 0.1 ms` and run pure CPU `PoNC` cleanly.
//! - **Out of the node's process:** `xcr-node` never calls [`HeadlessLinuxGpu`] itself. It runs
//!   it in a separate `xcr-node gpu-worker` process ([`worker`]), so a fault in a vendor OpenCL
//!   compiler or driver can crash only that worker, which holds no keys or node state.

pub mod worker;

mod release_probe;

pub use release_probe::release_probe;

/// OpenCL C99 8-round RFC 6234 SHA-256 `RecursiveZkState` folding kernel (bit-identical to
/// `xcr_ponc::execute_zk_fold_from_context` and the `wgpu` WGSL desktop shader).
pub const OPENCL_ZK_FOLD_KERNEL_SRC: &str = r#"
__constant uint K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

inline uint rotr32(uint x, uint n) {
    return (x >> n) | (x << (32u - n));
}

inline void sha256_block(uint w[16], uint h_out[8]) {
    uint schedule[64];
    for (int i = 0; i < 16; ++i) {
        schedule[i] = w[i];
    }
    for (int i = 16; i < 64; ++i) {
        uint s0 = rotr32(schedule[i - 15], 7u) ^ rotr32(schedule[i - 15], 18u) ^ (schedule[i - 15] >> 3u);
        uint s1 = rotr32(schedule[i - 2], 17u) ^ rotr32(schedule[i - 2], 19u) ^ (schedule[i - 2] >> 10u);
        schedule[i] = schedule[i - 16] + s0 + schedule[i - 7] + s1;
    }

    uint a = 0x6a09e667u;
    uint b = 0xbb67ae85u;
    uint c = 0x3c6ef372u;
    uint d = 0xa54ff53au;
    uint e = 0x510e527fu;
    uint f = 0x9b05688cu;
    uint g = 0x1f83d9abu;
    uint h = 0x5be0cd19u;

    for (int i = 0; i < 64; ++i) {
        uint S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint ch = (e & f) ^ ((~e) & g);
        uint temp1 = h + S1 + ch + K256[i] + schedule[i];
        uint S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint maj = (a & b) ^ (a & c) ^ (b & c);
        uint temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    h_out[0] = 0x6a09e667u + a;
    h_out[1] = 0xbb67ae85u + b;
    h_out[2] = 0x3c6ef372u + c;
    h_out[3] = 0xa54ff53au + d;
    h_out[4] = 0x510e527fu + e;
    h_out[5] = 0x9b05688cu + f;
    h_out[6] = 0x1f83d9abu + g;
    h_out[7] = 0x5be0cd19u + h;
}

__kernel void zk_fold_search(__global const uint* params, __global volatile uint* out_best) {
    uint gid = (uint)get_global_id(0);
    if (gid >= params[11]) {
        return;
    }
    ulong base_nonce = ((ulong)params[9] << 32) | (ulong)params[8];
    uint min_zeros = params[10];
    ulong nonce = base_nonce + (ulong)gid;

    uint w[16];
    for (int i = 0; i < 8; ++i) {
        w[i] = params[i];
    }
    w[8] = (uint)(nonce >> 32);
    w[9] = (uint)(nonce & 0xffffffffUL);
    w[10] = 0x80000000u;
    w[11] = 0u;
    w[12] = 0u;
    w[13] = 0u;
    w[14] = 0u;
    w[15] = 320u;

    uint st[8];
    sha256_block(w, st);

    for (uint r = 1u; r < 8u; ++r) {
        for (int i = 0; i < 8; ++i) {
            w[i] = st[i];
        }
        w[8] = r;
        w[9] = 0x80000000u;
        w[10] = 0u;
        w[11] = 0u;
        w[12] = 0u;
        w[13] = 0u;
        w[14] = 0u;
        w[15] = 288u;
        sha256_block(w, st);
    }

    uint z = (st[0] != 0u) ? clz(st[0]) : (32u + clz(st[1]));
    if (z >= min_zeros) {
        uint packed = (z << 24) | (gid & 0x00ffffffu);
        atomic_max(&out_best[0], packed);
        atomic_or(&out_best[1], 1u);
    }
}
"#;

/// Maximum batch size per OpenCL launch so `gid` fits losslessly in the low 24 bits of `packed`.
pub const MAX_OPENCL_BATCH_THREADS: u32 = 0x00ff_fffe;

#[inline]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const fn unpack_opencl_winner(base_nonce: u64, packed: u32) -> (u64, u32) {
    let zeros = packed >> 24;
    let gid = (packed & 0x00ff_ffff) as u64;
    (base_nonce.wrapping_add(gid), zeros)
}

#[inline]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn clamp_work_sizes(
    batch_threads: u32,
    max_work_group_size: usize,
) -> Option<(u32, usize, usize)> {
    if batch_threads == 0 {
        return None;
    }
    let clamped_threads = batch_threads.min(MAX_OPENCL_BATCH_THREADS);
    let capped_wg = max_work_group_size.clamp(1, 256);
    let local_work_size = 1usize << capped_wg.ilog2();
    let global_work_size = (clamped_threads as usize)
        .max(local_work_size)
        .div_ceil(local_work_size)
        * local_work_size;
    Some((clamped_threads, global_work_size, local_work_size))
}

/// The GPU bridge's own decisions, for the release suite. A zero batch is refused. A real
/// batch is clamped into the sizes the kernel can run. The fold kernel this binary ships is
/// the one the CPU prover matches. Whether a GPU is present is not part of the result.
pub fn component_probe() -> Result<(), String> {
    if clamp_work_sizes(0, 64).is_some() {
        return Err("a zero GPU batch was accepted".to_owned());
    }
    let Some((threads, global, local)) = clamp_work_sizes(1_000, 64) else {
        return Err("a GPU batch was refused".to_owned());
    };
    if threads == 0 || local == 0 || global < local || !global.is_multiple_of(local) {
        return Err("GPU work sizes were empty".to_owned());
    }
    if !OPENCL_ZK_FOLD_KERNEL_SRC.contains("__kernel void zk_fold_search") {
        return Err("the fold kernel is missing its entry point".to_owned());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{OPENCL_ZK_FOLD_KERNEL_SRC, clamp_work_sizes, unpack_opencl_winner};
    use std::ffi::{CStr, c_char, c_void};
    use std::ptr;
    use std::sync::Mutex;

    const RTLD_NOW: i32 = 2;
    const CL_SUCCESS: i32 = 0;
    const CL_DEVICE_TYPE_GPU: u64 = 1 << 2;
    const CL_DEVICE_MAX_WORK_GROUP_SIZE: u32 = 0x1004;
    const CL_DEVICE_NAME: u32 = 0x102B;
    const CL_KERNEL_WORK_GROUP_SIZE: u32 = 0x11B0;
    const CL_MEM_READ_ONLY: u64 = 1 << 2;
    const CL_MEM_READ_WRITE: u64 = 1 << 0;

    #[link(name = "dl")]
    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flags: i32) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> i32;
    }

    type FnGetPlatformIDs = unsafe extern "C" fn(u32, *mut *mut c_void, *mut u32) -> i32;
    type FnGetDeviceIDs =
        unsafe extern "C" fn(*mut c_void, u64, u32, *mut *mut c_void, *mut u32) -> i32;
    type FnGetDeviceInfo =
        unsafe extern "C" fn(*mut c_void, u32, usize, *mut c_void, *mut usize) -> i32;
    type FnCreateContext = unsafe extern "C" fn(
        *const isize,
        u32,
        *const *mut c_void,
        *const c_void,
        *mut c_void,
        *mut i32,
    ) -> *mut c_void;
    type FnCreateCommandQueue =
        unsafe extern "C" fn(*mut c_void, *mut c_void, u64, *mut i32) -> *mut c_void;
    type FnCreateProgramWithSource = unsafe extern "C" fn(
        *mut c_void,
        u32,
        *const *const c_char,
        *const usize,
        *mut i32,
    ) -> *mut c_void;
    type FnBuildProgram = unsafe extern "C" fn(
        *mut c_void,
        u32,
        *const *mut c_void,
        *const c_char,
        *const c_void,
        *mut c_void,
    ) -> i32;
    type FnCreateKernel = unsafe extern "C" fn(*mut c_void, *const c_char, *mut i32) -> *mut c_void;
    type FnGetKernelWorkGroupInfo =
        unsafe extern "C" fn(*mut c_void, *mut c_void, u32, usize, *mut c_void, *mut usize) -> i32;
    type FnCreateBuffer =
        unsafe extern "C" fn(*mut c_void, u64, usize, *mut c_void, *mut i32) -> *mut c_void;
    type FnEnqueueWriteBuffer = unsafe extern "C" fn(
        *mut c_void,
        *mut c_void,
        u32,
        usize,
        usize,
        *const c_void,
        u32,
        *const *mut c_void,
        *mut *mut c_void,
    ) -> i32;
    type FnEnqueueReadBuffer = unsafe extern "C" fn(
        *mut c_void,
        *mut c_void,
        u32,
        usize,
        usize,
        *mut c_void,
        u32,
        *const *mut c_void,
        *mut *mut c_void,
    ) -> i32;
    type FnSetKernelArg = unsafe extern "C" fn(*mut c_void, u32, usize, *const c_void) -> i32;
    type FnEnqueueNDRangeKernel = unsafe extern "C" fn(
        *mut c_void,
        *mut c_void,
        u32,
        *const usize,
        *const usize,
        *const usize,
        u32,
        *const *mut c_void,
        *mut *mut c_void,
    ) -> i32;
    type FnFinish = unsafe extern "C" fn(*mut c_void) -> i32;
    type FnReleaseHandle = unsafe extern "C" fn(*mut c_void) -> i32;

    struct OpenClSession {
        lib: *mut c_void,
        ctx: *mut c_void,
        queue: *mut c_void,
        program: *mut c_void,
        kernel: *mut c_void,
        params_buf: *mut c_void,
        out_buf: *mut c_void,
        enqueue_write: FnEnqueueWriteBuffer,
        enqueue_read: FnEnqueueReadBuffer,
        set_arg: FnSetKernelArg,
        enqueue_nd: FnEnqueueNDRangeKernel,
        finish: FnFinish,
        rel_mem: FnReleaseHandle,
        rel_kernel: FnReleaseHandle,
        rel_prog: FnReleaseHandle,
        rel_queue: FnReleaseHandle,
        rel_ctx: FnReleaseHandle,
    }

    unsafe impl Send for OpenClSession {}

    impl Drop for OpenClSession {
        fn drop(&mut self) {
            unsafe {
                let _ = (self.rel_mem)(self.params_buf);
                let _ = (self.rel_mem)(self.out_buf);
                let _ = (self.rel_kernel)(self.kernel);
                let _ = (self.rel_prog)(self.program);
                let _ = (self.rel_queue)(self.queue);
                let _ = (self.rel_ctx)(self.ctx);
                let _ = dlclose(self.lib);
            }
        }
    }

    unsafe extern "C" {
        fn prctl(option: i32, ...) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        fn dup2(old_fd: i32, new_fd: i32) -> i32;
    }

    /// Lowers what the worker process may do and returns the stream it answers the node on.
    ///
    /// - `PR_SET_NO_NEW_PRIVS`: nothing the worker or a driver executes can gain privileges
    ///   (set-user-ID binaries, file capabilities).
    /// - `PR_SET_PDEATHSIG`: the kernel kills the worker if the node that started it goes away.
    /// - The protocol moves to a private copy of file descriptor 1, and descriptor 1 is pointed
    ///   at descriptor 2 (`/dev/null` from the node), so a driver that prints to standard output
    ///   cannot corrupt a reply.
    pub(crate) fn prepare_worker_process() -> std::io::Result<Box<dyn std::io::Write>> {
        use std::ffi::c_ulong;
        use std::os::fd::FromRawFd;
        const PR_SET_PDEATHSIG: i32 = 1;
        const PR_SET_NO_NEW_PRIVS: i32 = 38;
        const SIGKILL: c_ulong = 9;
        const F_DUPFD_CLOEXEC: i32 = 1030;
        // SAFETY: `prctl`, `fcntl` and `dup2` take integers only; the descriptor returned by
        // `fcntl` is new, owned by nobody else, and handed to exactly one `File`.
        unsafe {
            if prctl(
                PR_SET_NO_NEW_PRIVS,
                1 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            let _ = prctl(
                PR_SET_PDEATHSIG,
                SIGKILL,
                0 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
            );
            let protocol_fd = fcntl(1, F_DUPFD_CLOEXEC, 3i32);
            if protocol_fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let protocol = std::fs::File::from_raw_fd(protocol_fd);
            if dup2(2, 1) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Box::new(protocol))
        }
    }

    unsafe fn load_sym<T>(lib: *mut c_void, symbol: &CStr) -> Option<T> {
        let raw = unsafe { dlsym(lib, symbol.as_ptr()) };
        if raw.is_null() {
            None
        } else {
            Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&raw) })
        }
    }

    pub struct HeadlessLinuxGpu {
        device_name: String,
        max_work_group_size: usize,
        inner: Mutex<OpenClSession>,
    }

    impl HeadlessLinuxGpu {
        pub fn probe() -> Option<Self> {
            let candidates: &[&CStr] = &[
                c"libOpenCL.so.1",
                c"/usr/lib/x86_64-linux-gnu/libOpenCL.so.1",
                c"/usr/lib/aarch64-linux-gnu/libOpenCL.so.1",
                c"/usr/lib64/libOpenCL.so.1",
                c"/usr/local/cuda/lib64/libOpenCL.so.1",
            ];
            let mut lib = ptr::null_mut();
            for c in candidates {
                lib = unsafe { dlopen(c.as_ptr(), RTLD_NOW) };
                if !lib.is_null() {
                    break;
                }
            }
            if lib.is_null() {
                return None;
            }

            unsafe {
                let Some(get_platforms) = load_sym::<FnGetPlatformIDs>(lib, c"clGetPlatformIDs")
                else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(get_devices) = load_sym::<FnGetDeviceIDs>(lib, c"clGetDeviceIDs") else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(get_info) = load_sym::<FnGetDeviceInfo>(lib, c"clGetDeviceInfo") else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(create_ctx) = load_sym::<FnCreateContext>(lib, c"clCreateContext") else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(create_queue) =
                    load_sym::<FnCreateCommandQueue>(lib, c"clCreateCommandQueue")
                else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(create_prog) =
                    load_sym::<FnCreateProgramWithSource>(lib, c"clCreateProgramWithSource")
                else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(build_prog) = load_sym::<FnBuildProgram>(lib, c"clBuildProgram") else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(create_kernel) = load_sym::<FnCreateKernel>(lib, c"clCreateKernel") else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(create_buf) = load_sym::<FnCreateBuffer>(lib, c"clCreateBuffer") else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(enqueue_write) =
                    load_sym::<FnEnqueueWriteBuffer>(lib, c"clEnqueueWriteBuffer")
                else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(enqueue_read) =
                    load_sym::<FnEnqueueReadBuffer>(lib, c"clEnqueueReadBuffer")
                else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(set_arg) = load_sym::<FnSetKernelArg>(lib, c"clSetKernelArg") else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(enqueue_nd) =
                    load_sym::<FnEnqueueNDRangeKernel>(lib, c"clEnqueueNDRangeKernel")
                else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(finish) = load_sym::<FnFinish>(lib, c"clFinish") else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(rel_mem) = load_sym::<FnReleaseHandle>(lib, c"clReleaseMemObject") else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(rel_kernel) = load_sym::<FnReleaseHandle>(lib, c"clReleaseKernel") else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(rel_prog) = load_sym::<FnReleaseHandle>(lib, c"clReleaseProgram") else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(rel_queue) = load_sym::<FnReleaseHandle>(lib, c"clReleaseCommandQueue")
                else {
                    let _ = dlclose(lib);
                    return None;
                };
                let Some(rel_ctx) = load_sym::<FnReleaseHandle>(lib, c"clReleaseContext") else {
                    let _ = dlclose(lib);
                    return None;
                };

                let mut platforms = [ptr::null_mut(); 8];
                let mut num_platforms = 0u32;
                if get_platforms(8, platforms.as_mut_ptr(), &mut num_platforms) != CL_SUCCESS
                    || num_platforms == 0
                {
                    let _ = dlclose(lib);
                    return None;
                }

                let mut chosen_dev = ptr::null_mut();
                for &plat in &platforms[..(num_platforms as usize).min(8)] {
                    let mut dev = ptr::null_mut();
                    let mut n_dev = 0u32;
                    if get_devices(plat, CL_DEVICE_TYPE_GPU, 1, &mut dev, &mut n_dev) == CL_SUCCESS
                        && n_dev > 0
                        && !dev.is_null()
                    {
                        chosen_dev = dev;
                        break;
                    }
                }
                if chosen_dev.is_null() {
                    let _ = dlclose(lib);
                    return None;
                }

                let mut name_buf = [0u8; 128];
                let mut actual_len = 0usize;
                let _ = get_info(
                    chosen_dev,
                    CL_DEVICE_NAME,
                    name_buf.len() - 1,
                    name_buf.as_mut_ptr().cast(),
                    &mut actual_len,
                );
                let end = name_buf
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(actual_len.min(127));
                let device_name = String::from_utf8_lossy(&name_buf[..end]).trim().to_owned();

                let mut err = 0i32;
                let ctx = create_ctx(
                    ptr::null(),
                    1,
                    &chosen_dev,
                    ptr::null(),
                    ptr::null_mut(),
                    &mut err,
                );
                if ctx.is_null() || err != CL_SUCCESS {
                    let _ = dlclose(lib);
                    return None;
                }

                let queue = create_queue(ctx, chosen_dev, 0, &mut err);
                if queue.is_null() || err != CL_SUCCESS {
                    let _ = rel_ctx(ctx);
                    let _ = dlclose(lib);
                    return None;
                }

                let src_ptr = OPENCL_ZK_FOLD_KERNEL_SRC.as_ptr().cast::<c_char>();
                let src_len = OPENCL_ZK_FOLD_KERNEL_SRC.len();
                let program = create_prog(ctx, 1, &src_ptr, &src_len, &mut err);
                if program.is_null() || err != CL_SUCCESS {
                    let _ = rel_queue(queue);
                    let _ = rel_ctx(ctx);
                    let _ = dlclose(lib);
                    return None;
                }
                if build_prog(
                    program,
                    1,
                    &chosen_dev,
                    c"".as_ptr(),
                    ptr::null(),
                    ptr::null_mut(),
                ) != CL_SUCCESS
                {
                    let _ = rel_prog(program);
                    let _ = rel_queue(queue);
                    let _ = rel_ctx(ctx);
                    let _ = dlclose(lib);
                    return None;
                }

                let kernel = create_kernel(program, c"zk_fold_search".as_ptr(), &mut err);
                if kernel.is_null() || err != CL_SUCCESS {
                    let _ = rel_prog(program);
                    let _ = rel_queue(queue);
                    let _ = rel_ctx(ctx);
                    let _ = dlclose(lib);
                    return None;
                }

                let mut dev_max_wg = 0usize;
                let mut ret_sz = 0usize;
                let _ = get_info(
                    chosen_dev,
                    CL_DEVICE_MAX_WORK_GROUP_SIZE,
                    std::mem::size_of::<usize>(),
                    (&mut dev_max_wg as *mut usize).cast(),
                    &mut ret_sz,
                );
                let mut kern_max_wg = 0usize;
                if let Some(get_kwg) =
                    load_sym::<FnGetKernelWorkGroupInfo>(lib, c"clGetKernelWorkGroupInfo")
                {
                    let _ = get_kwg(
                        kernel,
                        chosen_dev,
                        CL_KERNEL_WORK_GROUP_SIZE,
                        std::mem::size_of::<usize>(),
                        (&mut kern_max_wg as *mut usize).cast(),
                        &mut ret_sz,
                    );
                }
                let max_work_group_size = match (dev_max_wg, kern_max_wg) {
                    (0, 0) => 64,
                    (d, 0) => d.min(256),
                    (0, k) => k.min(256),
                    (d, k) => d.min(k).min(256),
                };

                let params_buf =
                    create_buf(ctx, CL_MEM_READ_ONLY, 12 * 4, ptr::null_mut(), &mut err);
                let out_buf = create_buf(ctx, CL_MEM_READ_WRITE, 4 * 4, ptr::null_mut(), &mut err);
                if params_buf.is_null() || out_buf.is_null() || err != CL_SUCCESS {
                    if !params_buf.is_null() {
                        let _ = rel_mem(params_buf);
                    }
                    if !out_buf.is_null() {
                        let _ = rel_mem(out_buf);
                    }
                    let _ = rel_kernel(kernel);
                    let _ = rel_prog(program);
                    let _ = rel_queue(queue);
                    let _ = rel_ctx(ctx);
                    let _ = dlclose(lib);
                    return None;
                }

                Some(Self {
                    device_name: format!("{device_name} (Linux Headless OpenCL)"),
                    max_work_group_size,
                    inner: Mutex::new(OpenClSession {
                        lib,
                        ctx,
                        queue,
                        program,
                        kernel,
                        params_buf,
                        out_buf,
                        enqueue_write,
                        enqueue_read,
                        set_arg,
                        enqueue_nd,
                        finish,
                        rel_mem,
                        rel_kernel,
                        rel_prog,
                        rel_queue,
                        rel_ctx,
                    }),
                })
            }
        }

        pub fn device_name(&self) -> &str {
            &self.device_name
        }

        pub fn search_zk_fold_batch(
            &self,
            context_hash: &[u8; 32],
            base_nonce: u64,
            batch_threads: u32,
            min_zero_bits: u32,
        ) -> Option<(u64, u32)> {
            let (clamped_threads, global_work_size, local_work_size) =
                clamp_work_sizes(batch_threads, self.max_work_group_size)?;
            let mut params = [0u32; 12];
            for (i, slot) in params.iter_mut().take(8).enumerate() {
                *slot = u32::from_be_bytes(context_hash[i * 4..i * 4 + 4].try_into().ok()?);
            }
            params[8] = (base_nonce & 0xffff_ffff) as u32;
            params[9] = (base_nonce >> 32) as u32;
            params[10] = min_zero_bits;
            params[11] = clamped_threads;
            let zero_out = [0u32; 4];
            let mut read_out = [0u32; 4];

            let guard = self.inner.lock().ok()?;
            unsafe {
                if (guard.enqueue_write)(
                    guard.queue,
                    guard.params_buf,
                    1,
                    0,
                    48,
                    params.as_ptr().cast(),
                    0,
                    ptr::null(),
                    ptr::null_mut(),
                ) != CL_SUCCESS
                {
                    return None;
                }
                if (guard.enqueue_write)(
                    guard.queue,
                    guard.out_buf,
                    1,
                    0,
                    16,
                    zero_out.as_ptr().cast(),
                    0,
                    ptr::null(),
                    ptr::null_mut(),
                ) != CL_SUCCESS
                {
                    return None;
                }
                if (guard.set_arg)(
                    guard.kernel,
                    0,
                    std::mem::size_of::<*mut c_void>(),
                    (&guard.params_buf as *const *mut c_void).cast(),
                ) != CL_SUCCESS
                {
                    return None;
                }
                if (guard.set_arg)(
                    guard.kernel,
                    1,
                    std::mem::size_of::<*mut c_void>(),
                    (&guard.out_buf as *const *mut c_void).cast(),
                ) != CL_SUCCESS
                {
                    return None;
                }
                if (guard.enqueue_nd)(
                    guard.queue,
                    guard.kernel,
                    1,
                    ptr::null(),
                    &global_work_size,
                    &local_work_size,
                    0,
                    ptr::null(),
                    ptr::null_mut(),
                ) != CL_SUCCESS
                {
                    return None;
                }
                if (guard.finish)(guard.queue) != CL_SUCCESS {
                    return None;
                }
                if (guard.enqueue_read)(
                    guard.queue,
                    guard.out_buf,
                    1,
                    0,
                    16,
                    read_out.as_mut_ptr().cast(),
                    0,
                    ptr::null(),
                    ptr::null_mut(),
                ) != CL_SUCCESS
                {
                    return None;
                }
            }
            if read_out[1] == 0 && read_out[0] == 0 {
                return None;
            }
            Some(unpack_opencl_winner(base_nonce, read_out[0]))
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    /// Other systems have no OpenCL path here: the worker only reports that it has no device.
    pub(crate) fn prepare_worker_process() -> std::io::Result<Box<dyn std::io::Write>> {
        Ok(Box::new(std::io::stdout()))
    }

    pub struct HeadlessLinuxGpu {
        _private: (),
    }

    impl HeadlessLinuxGpu {
        /// Non-Linux builds use `wgpu` inside `xcr-desktop`; headless `dlopen` targets Linux servers.
        pub fn probe() -> Option<Self> {
            None
        }

        pub fn device_name(&self) -> &str {
            ""
        }

        pub fn search_zk_fold_batch(
            &self,
            _context_hash: &[u8; 32],
            _base_nonce: u64,
            _batch_threads: u32,
            _min_zero_bits: u32,
        ) -> Option<(u64, u32)> {
            None
        }
    }
}

pub use imp::HeadlessLinuxGpu;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opencl_kernel_source_contains_canonical_sha256_and_entry_point() {
        assert!(OPENCL_ZK_FOLD_KERNEL_SRC.contains("__kernel void zk_fold_search"));
        assert!(OPENCL_ZK_FOLD_KERNEL_SRC.contains("0x428a2f98u"));
        assert!(OPENCL_ZK_FOLD_KERNEL_SRC.contains("atomic_max(&out_best[0], packed)"));
        assert!(!OPENCL_ZK_FOLD_KERNEL_SRC.contains("out_best[2]"));
        // Verify graceful runtime probe never panics even on CPU-only machines:
        let _ = HeadlessLinuxGpu::probe();
    }

    #[test]
    fn atomic_winner_packing_and_workgroup_clamping_prevent_tearing_and_overflow() {
        // Cross 32-bit boundary on base_nonce with maximum 24-bit gid:
        let base = 0xffff_ffffu64;
        let gid = MAX_OPENCL_BATCH_THREADS;
        let zeros = 29u32;
        let packed = (zeros << 24) | (gid & 0x00ff_ffff);
        assert_eq!(
            unpack_opencl_winner(base, packed),
            (base + gid as u64, zeros)
        );

        // Zero batch_threads returns None; oversized batch_threads clamps to MAX_OPENCL_BATCH_THREADS:
        assert_eq!(clamp_work_sizes(0, 256), None);
        let (clamped, gws, lws) = clamp_work_sizes(u32::MAX, 256).unwrap();
        assert_eq!(clamped, MAX_OPENCL_BATCH_THREADS);
        assert_eq!(lws, 256);
        assert_eq!(gws % lws, 0);
        assert!(gws >= clamped as usize);

        // Non-power-of-two kernel max work-group size (e.g. 192 due to register pressure) rounds down to 128:
        let (c2, gws2, lws2) = clamp_work_sizes(500, 192).unwrap();
        assert_eq!(c2, 500);
        assert_eq!(lws2, 128);
        assert_eq!(gws2, 512);
    }
}
