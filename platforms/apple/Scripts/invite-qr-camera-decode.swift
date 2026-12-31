// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Camera-style decode of rendered animated invite QR frames (real-scan check).
//
// Usage: swift invite-qr-camera-decode.swift <dir> [qr_px=365] [blur_sigma=0.8]
//
// Reads <dir>/frames.meta ("<w> <h>") and <dir>/frame-NNNN.rgba (straight RGBA, drawn size at 2x),
// emulates a phone camera filming the 10 fps animation at 30 fps (three captures per displayed
// frame; the third straddles the change to the next frame and is a 50/50 blend), downscales so
// the QR spans `qr_px` camera pixels, blurs, adds sensor noise, and decodes with Apple Vision
// (the detector family iOS uses). For each capture it prints
// "<capture> <seq> <blend> <symbolVersion|-> <errorCorrectedPayload hex|->" to captures.txt.

import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation
import Vision

let args = CommandLine.arguments
guard args.count >= 2 else {
    FileHandle.standardError.write("usage: invite-qr-camera-decode.swift <dir> [qr_px] [blur]\n".data(using: .utf8)!)
    exit(2)
}
let dir = URL(fileURLWithPath: args[1])
let targetPx = args.count > 2 ? Double(args[2]) ?? 365 : 365
let blurSigma = args.count > 3 ? Double(args[3]) ?? 0.8 : 0.8

let meta = try String(contentsOf: dir.appendingPathComponent("frames.meta"), encoding: .utf8)
    .split(whereSeparator: \.isWhitespace).compactMap { Int($0) }
let (w, h) = (meta[0], meta[1])
let context = CIContext(options: [.workingColorSpace: CGColorSpace(name: CGColorSpace.sRGB)!])

func loadFrame(_ seq: Int) -> CIImage? {
    let url = dir.appendingPathComponent(String(format: "frame-%04d.rgba", seq))
    guard let data = try? Data(contentsOf: url) else { return nil }
    return CIImage(
        bitmapData: data,
        bytesPerRow: w * 4,
        size: CGSize(width: w, height: h),
        format: .RGBA8,
        colorSpace: CGColorSpace(name: CGColorSpace.sRGB)
    )
}

/// Phone-camera emulation: dark surround, scale, blur, sensor noise.
func camera(_ image: CIImage) -> CGImage? {
    let scale = targetPx / Double(w)
    var img = image.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
    let surround = CIImage(color: CIColor(red: 0.07, green: 0.06, blue: 0.05))
        .cropped(to: img.extent.insetBy(dx: -120, dy: -160))
    img = img.composited(over: surround)
    let blur = CIFilter.gaussianBlur()
    blur.inputImage = img
    blur.radius = Float(blurSigma)
    img = blur.outputImage!.cropped(to: surround.extent)
    let noise = CIFilter.randomGenerator().outputImage!
        .transformed(by: CGAffineTransform(translationX: CGFloat.random(in: 0...500), y: 0))
        .cropped(to: img.extent)
    let tint = CIFilter.colorMatrix()
    tint.inputImage = noise
    tint.rVector = CIVector(x: 0.06, y: 0, z: 0, w: 0)
    tint.gVector = CIVector(x: 0, y: 0.06, z: 0, w: 0)
    tint.bVector = CIVector(x: 0, y: 0, z: 0.06, w: 0)
    tint.aVector = CIVector(x: 0, y: 0, z: 0, w: 1)
    tint.biasVector = CIVector(x: -0.03, y: -0.03, z: -0.03, w: 0)
    let add = CIFilter.additionCompositing()
    add.inputImage = tint.outputImage
    add.backgroundImage = img
    return context.createCGImage(add.outputImage!.cropped(to: surround.extent), from: surround.extent)
}

func decode(_ cg: CGImage) -> (Int, Data)? {
    let request = VNDetectBarcodesRequest()
    request.symbologies = [.qr]
    try? VNImageRequestHandler(cgImage: cg, options: [:]).perform([request])
    for obs in request.results ?? [] {
        if let qr = obs.barcodeDescriptor as? CIQRCodeDescriptor {
            return (qr.symbolVersion, qr.errorCorrectedPayload)
        }
    }
    return nil
}

var out = ""
var capture = 0
var seq = 1
while let frame = loadFrame(seq) {
    let next = loadFrame(seq + 1)
    for phase in 0..<3 {
        capture += 1
        var img = frame
        var blend = 0
        if phase == 2, let next {
            let mix = CIFilter.dissolveTransition()
            mix.inputImage = frame
            mix.targetImage = next
            mix.time = 0.5
            img = mix.outputImage!.cropped(to: frame.extent)
            blend = 1
        }
        if let cg = camera(img), let (version, payload) = decode(cg) {
            let hex = payload.map { String(format: "%02x", $0) }.joined()
            out += "\(capture) \(seq) \(blend) \(version) \(hex)\n"
        } else {
            out += "\(capture) \(seq) \(blend) - -\n"
        }
    }
    seq += 1
}
try out.write(to: dir.appendingPathComponent("captures.txt"), atomically: true, encoding: .utf8)
print("decoded captures written: \(capture)")
