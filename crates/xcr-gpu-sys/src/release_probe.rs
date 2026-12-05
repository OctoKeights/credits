//! Every pure decision of the GPU bridge, on fixed inputs, before a node release is signed.
//!
//! [`crate::component_probe`] is the batch-size and kernel-entry check. This calls that, then
//! the other decisions that do not ask whether a GPU is present: work-size boundaries, the
//! winner packing, and the worker protocol. Nothing here loads OpenCL or binds a device.

use std::io::{self, Read};

use crate::worker::{
    BatchSearch, MAX_DEVICE_NAME_BYTES, MAX_FRAME_BYTES, PROTOCOL_VERSION, SearchRequest,
    WORKER_COMMAND, WorkerMessage, read_message, serve, write_message,
};
use crate::{MAX_OPENCL_BATCH_THREADS, OPENCL_ZK_FOLD_KERNEL_SRC, clamp_work_sizes, unpack_opencl_winner};

/// The GPU bridge's pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    component_and_sizes()?;
    packing()?;
    protocol()?;
    worker_without_a_device()?;
    Ok(vec![
        "component xcr-gpu-sys zero_batch_refused batch_clamped kernel_present protocol_round_trip malformed_refused no_device_without_probe"
            .to_owned(),
    ])
}

fn decision(name: &str, holds: bool) -> Result<(), String> {
    if holds {
        Ok(())
    } else {
        Err(name.to_owned())
    }
}

fn component_and_sizes() -> Result<(), String> {
    crate::component_probe()?;
    decision(
        "xcr-gpu-sys.clamp_work_sizes a zero batch was accepted",
        clamp_work_sizes(0, 1).is_none() && clamp_work_sizes(0, 0).is_none(),
    )?;
    let (threads, global, local) = clamp_work_sizes(1, 64)
        .ok_or("xcr-gpu-sys.clamp_work_sizes a one-thread batch was refused")?;
    decision(
        "xcr-gpu-sys.clamp_work_sizes a positive batch was empty or not a multiple of the local size",
        threads > 0 && local > 0 && global >= local && global.is_multiple_of(local),
    )?;
    // A reported work-group of 0 is raised to 1; one above 256 is cut to 256.
    let (_, _, local_floor) = clamp_work_sizes(1, 0)
        .ok_or("xcr-gpu-sys.clamp_work_sizes a work-group of 0 was refused")?;
    let (_, _, local_cap) = clamp_work_sizes(1, usize::MAX)
        .ok_or("xcr-gpu-sys.clamp_work_sizes a huge work-group was refused")?;
    decision(
        "xcr-gpu-sys.clamp_work_sizes the local size was not clamped into 1..=256",
        local_floor == 1 && local_cap == 256,
    )?;
    // 192 is not a power of two: the local size rounds down to 128, and 500 threads
    // become a global size of 512.
    let (c2, g2, l2) = clamp_work_sizes(500, 192)
        .ok_or("xcr-gpu-sys.clamp_work_sizes a 500-thread batch was refused")?;
    decision(
        "xcr-gpu-sys.clamp_work_sizes a non-power-of-two work-group was not rounded down",
        c2 == 500 && l2 == 128 && g2 == 512 && g2.is_multiple_of(l2),
    )?;
    let (capped, gmax, lmax) = clamp_work_sizes(u32::MAX, 256)
        .ok_or("xcr-gpu-sys.clamp_work_sizes the largest batch was refused")?;
    decision(
        "xcr-gpu-sys.clamp_work_sizes the largest batch was not cut to the 24-bit limit",
        capped == MAX_OPENCL_BATCH_THREADS
            && lmax == 256
            && gmax.is_multiple_of(lmax)
            && gmax >= capped as usize,
    )?;
    // One thread in a 256-wide group still launches a whole group.
    let (t1, g1, l1) = clamp_work_sizes(1, 256)
        .ok_or("xcr-gpu-sys.clamp_work_sizes a single thread in a full group was refused")?;
    decision(
        "xcr-gpu-sys.clamp_work_sizes one thread did not round the global size up to the local size",
        t1 == 1 && l1 == 256 && g1 == 256,
    )?;
    decision(
        "xcr-gpu-sys.kernel the fold kernel is missing its entry point or its SHA-256 table",
        OPENCL_ZK_FOLD_KERNEL_SRC.contains("__kernel void zk_fold_search")
            && OPENCL_ZK_FOLD_KERNEL_SRC.contains("sha256_block")
            && OPENCL_ZK_FOLD_KERNEL_SRC.contains("0x428a2f98u")
            && !OPENCL_ZK_FOLD_KERNEL_SRC.is_empty(),
    )?;
    Ok(())
}

fn packing() -> Result<(), String> {
    let base = 0xffff_ffffu64;
    let gid = MAX_OPENCL_BATCH_THREADS;
    let zeros = 29u32;
    let packed = (zeros << 24) | (gid & 0x00ff_ffff);
    decision(
        "xcr-gpu-sys.unpack_opencl_winner a winner on the 32-bit boundary unpacked wrong",
        unpack_opencl_winner(base, packed) == (base + u64::from(gid), zeros),
    )?;
    decision(
        "xcr-gpu-sys.unpack_opencl_winner a zero packing was not nonce 0 with 0 zeros",
        unpack_opencl_winner(0, 0) == (0, 0),
    )?;
    // The high byte is the zero count; adding the gid onto u64::MAX wraps.
    let wrapped = unpack_opencl_winner(u64::MAX, 0x0100_0001);
    decision(
        "xcr-gpu-sys.unpack_opencl_winner the gid did not wrap onto the base nonce",
        wrapped == (0, 1),
    )?;
    Ok(())
}

fn protocol() -> Result<(), String> {
    decision(
        "xcr-gpu-sys.worker the command name changed",
        WORKER_COMMAND == "gpu-worker" && PROTOCOL_VERSION == 1,
    )?;
    let search = SearchRequest {
        context_hash: [7; 32],
        base_nonce: 1 << 40,
        batch_threads: 16,
        min_zero_bits: 6,
    };
    let messages = [
        WorkerMessage::Ready {
            version: PROTOCOL_VERSION,
            device_name: "stand-in".into(),
        },
        WorkerMessage::NoDevice {
            version: PROTOCOL_VERSION,
        },
        WorkerMessage::Search(search),
        WorkerMessage::Found(None),
        WorkerMessage::Found(Some((u64::MAX, 256))),
    ];
    for msg in &messages {
        let encoded = msg.encode();
        let decoded = WorkerMessage::decode(&encoded)
            .map_err(|_| format!("xcr-gpu-sys.worker a message it encoded was refused: {msg:?}"))?;
        decision(
            "xcr-gpu-sys.worker a message did not round-trip",
            &decoded == msg,
        )?;
        let mut frame = Vec::new();
        write_message(&mut frame, msg).map_err(|e| format!("xcr-gpu-sys.worker write: {e}"))?;
        let mut input = InterruptOnce {
            pending: true,
            data: &frame,
            at: 0,
        };
        let got = read_message(&mut input)
            .map_err(|e| format!("xcr-gpu-sys.worker read: {e}"))?
            .ok_or("xcr-gpu-sys.worker a framed message read as the end of the stream")?;
        decision(
            "xcr-gpu-sys.worker a framed message did not round-trip",
            got == *msg,
        )?;
    }
    decision(
        "xcr-gpu-sys.worker a found message at 257 zero bits was accepted",
        WorkerMessage::decode(&found_body(1, 1, 257)).is_err(),
    )?;
    decision(
        "xcr-gpu-sys.worker a found-nothing message that carried a nonce was accepted",
        WorkerMessage::decode(&found_body(0, 1, 0)).is_err(),
    )?;
    decision(
        "xcr-gpu-sys.worker an empty frame was accepted",
        WorkerMessage::decode(&[]).is_err(),
    )?;
    decision(
        "xcr-gpu-sys.worker an unknown message type was accepted",
        WorkerMessage::decode(&[0x7f, 0, 0]).is_err(),
    )?;
    decision(
        "xcr-gpu-sys.worker a device name that is not UTF-8 was accepted",
        WorkerMessage::decode(&[0x01, 1, 0, 0xff, 0xfe]).is_err(),
    )?;
    decision(
        "xcr-gpu-sys.worker a control character in the device name was accepted",
        WorkerMessage::decode(&ready_named("a\nb")).is_err(),
    )?;
    let mut long = vec![0x01, 1, 0];
    long.extend(std::iter::repeat_n(b'x', MAX_DEVICE_NAME_BYTES + 1));
    decision(
        "xcr-gpu-sys.worker a device name past 255 bytes was accepted",
        WorkerMessage::decode(&long).is_err(),
    )?;
    let wide = "a".repeat(254) + "é";
    let ready = WorkerMessage::Ready {
        version: 1,
        device_name: wide,
    };
    let WorkerMessage::Ready { device_name, .. } = WorkerMessage::decode(&ready.encode())
        .map_err(|_| "xcr-gpu-sys.worker a name cut on a character boundary was refused".to_owned())?
    else {
        return Err("xcr-gpu-sys.worker a ready message decoded as something else".to_owned());
    };
    decision(
        "xcr-gpu-sys.worker a name was cut through a character",
        device_name.len() == 254 && device_name.chars().all(|c| c == 'a'),
    )?;
    decision(
        "xcr-gpu-sys.worker a no-device message with a trailing byte was accepted",
        WorkerMessage::decode(&[0x02, 1, 0, 0]).is_err(),
    )?;
    decision(
        "xcr-gpu-sys.worker a short search was accepted",
        WorkerMessage::decode(&[0x10, 0]).is_err(),
    )?;

    decision(
        "xcr-gpu-sys.worker a clean end of stream was an error",
        read_message(&mut &[][..])
            .map_err(|e| format!("xcr-gpu-sys.worker read: {e}"))?
            .is_none(),
    )?;
    decision(
        "xcr-gpu-sys.worker an empty frame length was accepted",
        read_message(&mut &[0, 0, 0, 0][..]).is_err(),
    )?;
    decision(
        "xcr-gpu-sys.worker an oversized frame length was accepted",
        read_message(&mut &(MAX_FRAME_BYTES as u32 + 1).to_le_bytes()[..]).is_err(),
    )?;
    decision(
        "xcr-gpu-sys.worker a length cut short was accepted",
        read_message(&mut &[2, 0][..]).is_err(),
    )?;
    let mut cut = Vec::new();
    write_message(&mut cut, &WorkerMessage::Search(search))
        .map_err(|e| format!("xcr-gpu-sys.worker write: {e}"))?;
    cut.truncate(10);
    decision(
        "xcr-gpu-sys.worker a payload cut short was accepted",
        read_message(&mut cut.as_slice()).is_err(),
    )?;
    Ok(())
}

fn found_body(flag: u8, nonce: u64, zeros: u32) -> Vec<u8> {
    let mut body = vec![0x11, flag];
    body.extend_from_slice(&nonce.to_le_bytes());
    body.extend_from_slice(&zeros.to_le_bytes());
    body
}

fn ready_named(name: &str) -> Vec<u8> {
    WorkerMessage::Ready {
        version: 1,
        device_name: name.to_owned(),
    }
    .encode()
}

/// `Read` that returns [`io::ErrorKind::Interrupted`] once, then the bytes.
struct InterruptOnce<'a> {
    pending: bool,
    data: &'a [u8],
    at: usize,
}

impl Read for InterruptOnce<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pending {
            self.pending = false;
            return Err(io::Error::new(io::ErrorKind::Interrupted, "once"));
        }
        if self.at >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(self.data.len() - self.at).min(1);
        buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

struct StandIn;

impl BatchSearch for StandIn {
    fn device_name(&self) -> &str {
        "stand-in"
    }

    fn search(&self, req: &SearchRequest) -> Option<(u64, u32)> {
        (req.min_zero_bits == 0).then_some((req.base_nonce, 0))
    }
}

fn worker_without_a_device() -> Result<(), String> {
    let mut output = Vec::new();
    serve(None, &mut &[][..], &mut output)
        .map_err(|e| format!("xcr-gpu-sys.worker serve: {e}"))?;
    let announced = read_message(&mut output.as_slice())
        .map_err(|e| format!("xcr-gpu-sys.worker serve: {e}"))?
        .ok_or("xcr-gpu-sys.worker a worker with no device said nothing")?;
    decision(
        "xcr-gpu-sys.worker a worker with no device did not say so",
        announced
            == WorkerMessage::NoDevice {
                version: PROTOCOL_VERSION,
            },
    )?;

    let mut input = Vec::new();
    let hit = SearchRequest {
        context_hash: [1; 32],
        base_nonce: 4,
        batch_threads: 1,
        min_zero_bits: 0,
    };
    let miss = SearchRequest {
        min_zero_bits: 3,
        ..hit
    };
    write_message(&mut input, &WorkerMessage::Search(hit))
        .map_err(|e| format!("xcr-gpu-sys.worker write: {e}"))?;
    write_message(&mut input, &WorkerMessage::Search(miss))
        .map_err(|e| format!("xcr-gpu-sys.worker write: {e}"))?;
    let mut output = Vec::new();
    serve(Some(&StandIn), &mut input.as_slice(), &mut output)
        .map_err(|e| format!("xcr-gpu-sys.worker serve: {e}"))?;
    let mut replies = output.as_slice();
    let ready = read_message(&mut replies)
        .map_err(|e| format!("xcr-gpu-sys.worker serve: {e}"))?
        .ok_or("xcr-gpu-sys.worker the stand-in worker did not announce")?;
    decision(
        "xcr-gpu-sys.worker the stand-in worker announced the wrong device",
        ready
            == WorkerMessage::Ready {
                version: PROTOCOL_VERSION,
                device_name: "stand-in".into(),
            },
    )?;
    let found = read_message(&mut replies)
        .map_err(|e| format!("xcr-gpu-sys.worker serve: {e}"))?
        .ok_or("xcr-gpu-sys.worker the stand-in worker did not answer a hit")?;
    decision(
        "xcr-gpu-sys.worker a search that meets the bar was not returned",
        found == WorkerMessage::Found(Some((4, 0))),
    )?;
    let none = read_message(&mut replies)
        .map_err(|e| format!("xcr-gpu-sys.worker serve: {e}"))?
        .ok_or("xcr-gpu-sys.worker the stand-in worker did not answer a miss")?;
    decision(
        "xcr-gpu-sys.worker a search that misses was reported as a find",
        none == WorkerMessage::Found(None),
    )?;

    let mut not_work = Vec::new();
    write_message(&mut not_work, &WorkerMessage::Found(None))
        .map_err(|e| format!("xcr-gpu-sys.worker write: {e}"))?;
    let mut output = Vec::new();
    decision(
        "xcr-gpu-sys.worker a worker given something other than a search kept going",
        serve(Some(&StandIn), &mut not_work.as_slice(), &mut output).is_err(),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
