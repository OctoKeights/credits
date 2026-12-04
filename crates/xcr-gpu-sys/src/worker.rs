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

//! The OpenCL worker process and the protocol the node speaks to it.
//!
//! Vendor OpenCL drivers compile and run kernels in native code that this project cannot check.
//! So `xcr-node` never loads them: it starts a copy of itself as `xcr-node gpu-worker` and talks
//! to it over the worker's standard input and output. The worker is given only what one search
//! needs (a 32-byte context hash, a nonce range and a difficulty) and answers with at most one
//! nonce. It never sees a key, a wallet, the node's data folder or its environment, and whatever
//! it answers is checked again on the CPU before a share is made from it.
//!
//! **Frames.** Each message is a little-endian `u32` payload length (1 to [`MAX_FRAME_BYTES`])
//! followed by the payload, whose first byte is the message type:
//!
//! | Type | Direction | Payload after the type byte |
//! | :--- | :--- | :--- |
//! | `0x01` ready | worker to node | protocol version (`u16`), GPU name (UTF-8, at most 255 bytes) |
//! | `0x02` no device | worker to node | protocol version (`u16`) |
//! | `0x10` search | node to worker | context hash (32 bytes), base nonce (`u64`), batch size (`u32`), minimum zero bits (`u32`) |
//! | `0x11` found | worker to node | `0` or `1`, nonce (`u64`), zero bits (`u32`); all zero when nothing was found |
//!
//! A frame of any other length or type, or a value out of range, is a protocol error: the node
//! stops the worker and carries on with CPU work.

use std::io::{self, Read, Write};

/// The `xcr-node` command that runs this worker.
pub const WORKER_COMMAND: &str = "gpu-worker";

/// The protocol version. The node refuses a worker that announces another one.
pub const PROTOCOL_VERSION: u16 = 1;

/// The largest payload either side sends or accepts.
pub const MAX_FRAME_BYTES: usize = 512;

/// The longest GPU name a worker announces, in bytes.
pub const MAX_DEVICE_NAME_BYTES: usize = 255;

const TAG_READY: u8 = 0x01;
const TAG_NO_DEVICE: u8 = 0x02;
const TAG_SEARCH: u8 = 0x10;
const TAG_FOUND: u8 = 0x11;

/// One batch of zk-fold search work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchRequest {
    pub context_hash: [u8; 32],
    pub base_nonce: u64,
    pub batch_threads: u32,
    pub min_zero_bits: u32,
}

/// A message between the node and its GPU worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkerMessage {
    /// The worker found a GPU and built the kernel.
    Ready {
        version: u16,
        device_name: String,
    },
    /// The worker found no usable GPU; it exits after saying so.
    NoDevice {
        version: u16,
    },
    Search(SearchRequest),
    /// The best nonce of the batch and its zero bits, if one met the minimum.
    Found(Option<(u64, u32)>),
}

fn invalid(why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("gpu worker protocol: {why}"),
    )
}

impl WorkerMessage {
    /// The payload of this message's frame.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        match self {
            Self::Ready {
                version,
                device_name,
            } => {
                out.push(TAG_READY);
                out.extend_from_slice(&version.to_le_bytes());
                let mut end = device_name.len().min(MAX_DEVICE_NAME_BYTES);
                while !device_name.is_char_boundary(end) {
                    end -= 1;
                }
                out.extend_from_slice(&device_name.as_bytes()[..end]);
            }
            Self::NoDevice { version } => {
                out.push(TAG_NO_DEVICE);
                out.extend_from_slice(&version.to_le_bytes());
            }
            Self::Search(req) => {
                out.push(TAG_SEARCH);
                out.extend_from_slice(&req.context_hash);
                out.extend_from_slice(&req.base_nonce.to_le_bytes());
                out.extend_from_slice(&req.batch_threads.to_le_bytes());
                out.extend_from_slice(&req.min_zero_bits.to_le_bytes());
            }
            Self::Found(found) => {
                out.push(TAG_FOUND);
                let (flag, nonce, zeros) = match found {
                    Some((nonce, zeros)) => (1u8, *nonce, *zeros),
                    None => (0, 0, 0),
                };
                out.push(flag);
                out.extend_from_slice(&nonce.to_le_bytes());
                out.extend_from_slice(&zeros.to_le_bytes());
            }
        }
        out
    }

    /// Reads a payload back, refusing anything that is not exactly one well-formed message.
    pub fn decode(payload: &[u8]) -> io::Result<Self> {
        let (&tag, body) = payload
            .split_first()
            .ok_or_else(|| invalid("empty frame"))?;
        match tag {
            TAG_READY => {
                let (version, name) = body
                    .split_first_chunk::<2>()
                    .ok_or_else(|| invalid("short ready"))?;
                if name.len() > MAX_DEVICE_NAME_BYTES {
                    return Err(invalid("device name too long"));
                }
                let device_name =
                    std::str::from_utf8(name).map_err(|_| invalid("device name is not UTF-8"))?;
                if device_name.chars().any(char::is_control) {
                    return Err(invalid("control character in device name"));
                }
                Ok(Self::Ready {
                    version: u16::from_le_bytes(*version),
                    device_name: device_name.to_owned(),
                })
            }
            TAG_NO_DEVICE => {
                let version: [u8; 2] = body.try_into().map_err(|_| invalid("bad no-device"))?;
                Ok(Self::NoDevice {
                    version: u16::from_le_bytes(version),
                })
            }
            TAG_SEARCH => {
                let body: &[u8; 48] = body.try_into().map_err(|_| invalid("bad search"))?;
                let (hash, rest) = body.split_first_chunk::<32>().expect("48 > 32");
                let (nonce, rest) = rest.split_first_chunk::<8>().expect("16 > 8");
                let (threads, bits) = rest.split_first_chunk::<4>().expect("8 > 4");
                let bits: [u8; 4] = bits.try_into().expect("4 bytes left");
                Ok(Self::Search(SearchRequest {
                    context_hash: *hash,
                    base_nonce: u64::from_le_bytes(*nonce),
                    batch_threads: u32::from_le_bytes(*threads),
                    min_zero_bits: u32::from_le_bytes(bits),
                }))
            }
            TAG_FOUND => {
                let body: &[u8; 13] = body.try_into().map_err(|_| invalid("bad found"))?;
                let (&flag, rest) = body.split_first().expect("13 bytes");
                let (nonce, zeros) = rest.split_first_chunk::<8>().expect("12 > 8");
                let zeros: [u8; 4] = zeros.try_into().expect("4 bytes left");
                let (nonce, zeros) = (u64::from_le_bytes(*nonce), u32::from_le_bytes(zeros));
                match flag {
                    0 if nonce == 0 && zeros == 0 => Ok(Self::Found(None)),
                    1 if zeros <= 256 => Ok(Self::Found(Some((nonce, zeros)))),
                    _ => Err(invalid("bad found flag or zero bits")),
                }
            }
            _ => Err(invalid("unknown message type")),
        }
    }
}

/// Writes one framed message and flushes it.
pub fn write_message(out: &mut impl Write, msg: &WorkerMessage) -> io::Result<()> {
    let payload = msg.encode();
    debug_assert!(!payload.is_empty() && payload.len() <= MAX_FRAME_BYTES);
    out.write_all(&(payload.len() as u32).to_le_bytes())?;
    out.write_all(&payload)?;
    out.flush()
}

/// Reads one framed message. `Ok(None)` when the stream ended cleanly between frames; an end
/// inside a frame, an oversized length or a malformed payload is an error.
pub fn read_message(input: &mut impl Read) -> io::Result<Option<WorkerMessage>> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < len.len() {
        match input.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_le_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(invalid("frame length out of range"));
    }
    let mut payload = vec![0u8; len];
    input.read_exact(&mut payload)?;
    WorkerMessage::decode(&payload).map(Some)
}

/// What the worker searches with: the OpenCL GPU, or a stand-in in tests.
pub trait BatchSearch {
    fn device_name(&self) -> &str;
    fn search(&self, req: &SearchRequest) -> Option<(u64, u32)>;
}

impl BatchSearch for crate::HeadlessLinuxGpu {
    fn device_name(&self) -> &str {
        Self::device_name(self)
    }

    fn search(&self, req: &SearchRequest) -> Option<(u64, u32)> {
        self.search_zk_fold_batch(
            &req.context_hash,
            req.base_nonce,
            req.batch_threads,
            req.min_zero_bits,
        )
    }
}

/// The worker's side of the protocol: announce the device (or its absence), then answer each
/// search until the node closes the input. Any message other than a search ends the worker.
pub fn serve(
    device: Option<&dyn BatchSearch>,
    input: &mut impl Read,
    output: &mut impl Write,
) -> io::Result<()> {
    let Some(device) = device else {
        return write_message(
            output,
            &WorkerMessage::NoDevice {
                version: PROTOCOL_VERSION,
            },
        );
    };
    write_message(
        output,
        &WorkerMessage::Ready {
            version: PROTOCOL_VERSION,
            device_name: device.device_name().to_owned(),
        },
    )?;
    while let Some(msg) = read_message(input)? {
        let WorkerMessage::Search(req) = msg else {
            return Err(invalid("the worker only takes searches"));
        };
        write_message(output, &WorkerMessage::Found(device.search(&req)))?;
    }
    Ok(())
}

/// `xcr-node gpu-worker`: lowers what this process may do, loads OpenCL, and serves the node on
/// standard input and output. Returns the exit code.
///
/// On Linux the worker first sets `PR_SET_NO_NEW_PRIVS` (nothing it runs can gain privileges),
/// asks to be killed if the node goes away (`PR_SET_PDEATHSIG`), and moves the protocol off file
/// descriptor 1 so that a driver printing to standard output cannot corrupt a reply.
pub fn run_worker_on_stdio() -> i32 {
    let mut output = match crate::imp::prepare_worker_process() {
        Ok(out) => out,
        Err(_) => return 1,
    };
    let gpu = crate::HeadlessLinuxGpu::probe();
    let stdin = io::stdin();
    let mut input = stdin.lock();
    match serve(
        gpu.as_ref().map(|g| g as &dyn BatchSearch),
        &mut input,
        &mut output,
    ) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeGpu;

    impl BatchSearch for FakeGpu {
        fn device_name(&self) -> &str {
            "Fake GPU"
        }

        fn search(&self, req: &SearchRequest) -> Option<(u64, u32)> {
            (req.min_zero_bits < 8).then_some((req.base_nonce + 3, 9))
        }
    }

    fn frame(msg: &WorkerMessage) -> Vec<u8> {
        let mut out = Vec::new();
        write_message(&mut out, msg).unwrap();
        out
    }

    fn request(min_zero_bits: u32) -> SearchRequest {
        SearchRequest {
            context_hash: [7; 32],
            base_nonce: 1 << 40,
            batch_threads: 16_384,
            min_zero_bits,
        }
    }

    #[test]
    fn every_message_round_trips_through_a_frame() {
        let messages = [
            WorkerMessage::Ready {
                version: PROTOCOL_VERSION,
                device_name: "NVIDIA RTX (Linux Headless OpenCL)".into(),
            },
            WorkerMessage::NoDevice {
                version: PROTOCOL_VERSION,
            },
            WorkerMessage::Search(request(6)),
            WorkerMessage::Found(None),
            WorkerMessage::Found(Some((u64::MAX, 31))),
        ];
        let mut stream = Vec::new();
        for m in &messages {
            stream.extend(frame(m));
        }
        let mut input = stream.as_slice();
        for m in &messages {
            assert_eq!(read_message(&mut input).unwrap().as_ref(), Some(m));
        }
        assert_eq!(read_message(&mut input).unwrap(), None, "clean end");
    }

    #[test]
    fn malformed_frames_are_refused() {
        let bad: [&[u8]; 9] = [
            &[0, 0, 0, 0],                         // empty frame
            &[0xff, 0xff, 0xff, 0x7f, 1],          // oversized length
            &[3, 0, 0, 0, 0x7f, 0, 0],             // unknown type
            &[2, 0, 0, 0, TAG_SEARCH, 0],          // short search
            &[4, 0, 0, 0, TAG_NO_DEVICE, 1, 0, 0], // no-device with a trailing byte
            &[
                14, 0, 0, 0, TAG_FOUND, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ], // bad flag
            &[
                14, 0, 0, 0, TAG_FOUND, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ], // "none" with a nonce
            &[5, 0, 0, 0, TAG_READY, 1, 0, 0xff, 0xfe], // name not UTF-8
            &[2, 0],                               // cut in the length
        ];
        for frame in bad {
            assert!(read_message(&mut &frame[..]).is_err(), "{frame:?}");
        }
        let mut cut = frame(&WorkerMessage::Search(request(6)));
        cut.truncate(20);
        assert!(
            read_message(&mut cut.as_slice()).is_err(),
            "cut in the payload"
        );
        let long_name = "x".repeat(400);
        let ready = WorkerMessage::Ready {
            version: 1,
            device_name: long_name,
        };
        let WorkerMessage::Ready { device_name, .. } = read_message(&mut frame(&ready).as_slice())
            .unwrap()
            .unwrap()
        else {
            panic!("ready expected");
        };
        assert_eq!(
            device_name.len(),
            MAX_DEVICE_NAME_BYTES,
            "names are cut to fit"
        );
    }

    #[test]
    fn the_worker_answers_each_search_and_stops_when_the_node_closes_its_input() {
        let mut input = Vec::new();
        input.extend(frame(&WorkerMessage::Search(request(6))));
        input.extend(frame(&WorkerMessage::Search(request(20))));
        let mut output = Vec::new();
        serve(Some(&FakeGpu), &mut input.as_slice(), &mut output).unwrap();
        let mut replies = output.as_slice();
        assert_eq!(
            read_message(&mut replies).unwrap(),
            Some(WorkerMessage::Ready {
                version: PROTOCOL_VERSION,
                device_name: "Fake GPU".into()
            })
        );
        assert_eq!(
            read_message(&mut replies).unwrap(),
            Some(WorkerMessage::Found(Some(((1 << 40) + 3, 9))))
        );
        assert_eq!(
            read_message(&mut replies).unwrap(),
            Some(WorkerMessage::Found(None))
        );
        assert_eq!(read_message(&mut replies).unwrap(), None);
    }

    #[test]
    fn a_worker_without_a_gpu_says_so_and_a_worker_given_anything_but_work_stops() {
        let mut output = Vec::new();
        serve(None, &mut [].as_slice(), &mut output).unwrap();
        assert_eq!(
            read_message(&mut output.as_slice()).unwrap(),
            Some(WorkerMessage::NoDevice {
                version: PROTOCOL_VERSION
            })
        );

        let not_work = frame(&WorkerMessage::Found(None));
        let mut output = Vec::new();
        assert!(serve(Some(&FakeGpu), &mut not_work.as_slice(), &mut output).is_err());
    }
}
