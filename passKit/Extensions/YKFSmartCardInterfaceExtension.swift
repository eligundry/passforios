//
//  YKFSmartCardInterfaceExtension.swift
//  pass
//
//  Created by Mingshen Sun on 12/15/24.
//  Copyright © 2024 Bob Sun. All rights reserved.
//

import CryptoTokenKit
import Gopenpgp
import YubiKit

public enum Algorithm {
    case rsa
    case others
}

public struct ApplicationRelatedData {
    public let isCommandChaining: Bool
    public let decryptionAlgorithm: Algorithm
}

public extension YKFSmartCardInterface {
    func selectOpenPGPApplication() async throws {
        try await selectApplication(YubiKeyAPDU.selectOpenPGPApplication())
    }

    func verify(password: String) async throws {
        try await executeCommand(YubiKeyAPDU.verify(password: password))
    }

    func getApplicationRelatedData() async throws -> ApplicationRelatedData {
        let data = try await executeCommand(YubiKeyAPDU.getApplicationRelatedData())
        var isCommandChaining = false
        var algorithm = Algorithm.others
        let tlv = TKBERTLVRecord.sequenceOfRecords(from: data)!
        for record in TKBERTLVRecord.sequenceOfRecords(from: tlv.first!.value)! {
            if record.tag == 0x5F52 { // 0x5f52: Historical Bytes
                let historical = record.value
                if historical.count < 4 {
                    isCommandChaining = false
                }
                if historical[0] != 0 {
                    isCommandChaining = false
                }
                let dos = historical[1 ..< historical.endIndex - 3]
                for record2 in TKCompactTLVRecord.sequenceOfRecords(from: dos)! where record2.tag == 7 && record2.value.count == 3 {
                    isCommandChaining = (record2.value[2] & 0x80) != 0
                }
            } else if record.tag == 0x73 { // 0x73: Discretionary data objects
                // 0xC2: Algorithm attributes decryption, 0x01: RSA
                for record2 in TKBERTLVRecord.sequenceOfRecords(from: record.value)! where record2.tag == 0xC2 && record2.value.first! == 0x01 {
                    algorithm = .rsa
                }
            }
        }
        return ApplicationRelatedData(isCommandChaining: isCommandChaining, decryptionAlgorithm: algorithm)
    }

    func decipher(ciphertext: Data) async throws -> Data {
        let applicationRelatedData = try await getApplicationRelatedData()
        guard applicationRelatedData.decryptionAlgorithm == .rsa else {
            throw AppError.yubiKey(.decipher(message: "Encryption key algorithm is not supported. Supported algorithm: RSA."))
        }

        guard let keyPackets = try? createPGPMessage(from: ciphertext)?.splitMessage().getBinaryKeyPacket(),
              let mpi1 = RSAEncryptedSessionKey.encryptedMPI(from: keyPackets) else {
            throw AppError.yubiKey(.decipher(message: "Failed to get encrypted MPI."))
        }

        let apdus = applicationRelatedData.isCommandChaining ? YubiKeyAPDU.decipherChained(data: mpi1) : YubiKeyAPDU.decipherExtended(data: mpi1)

        for (idx, apdu) in apdus.enumerated() {
            let data = try await executeCommand(apdu)
            // the last response must have the data
            if idx == apdus.endIndex - 1 {
                return data
            }
        }

        throw AppError.yubiKey(.verify(message: "Failed to execute decipher."))
    }
}

/// Reads the RSA-encrypted session key from public-key encrypted session key packets (RFC 9580, section 5.1),
/// so that a smart card can decipher it.
enum RSAEncryptedSessionKey {
    private static let publicKeyEncryptedSessionKeyTag: UInt8 = 1
    private static let rsaAlgorithms: Set<UInt8> = [1, 2] // RSA (Encrypt or Sign), RSA Encrypt-Only

    /// Returns the encrypted MPI of the first version 3 RSA packet in `packets`, or `nil` if there is none.
    ///
    /// - Parameter packets: Binary OpenPGP packets, e.g. the key packets of a split message.
    static func encryptedMPI(from packets: Data) -> Data? {
        let bytes = [UInt8](packets)
        var offset = 0
        while let packet = readPacketHeader(bytes, at: offset) {
            let bodyStart = packet.bodyStart
            let bodyEnd = bodyStart + packet.bodyLength
            // Body of a version 3 packet: version (1), key ID (8), algorithm (1), MPI.
            if packet.tag == publicKeyEncryptedSessionKeyTag, packet.bodyLength >= 12, bytes[bodyStart] == 3, rsaAlgorithms.contains(bytes[bodyStart + 9]) {
                let mpiStart = bodyStart + 10
                let bitCount = Int(bytes[mpiStart]) << 8 | Int(bytes[mpiStart + 1])
                let mpiEnd = mpiStart + 2 + (bitCount + 7) / 8
                guard mpiEnd <= bodyEnd else {
                    return nil
                }
                return Data(bytes[(mpiStart + 2) ..< mpiEnd])
            }
            offset = bodyEnd
        }
        return nil
    }

    private typealias BodyLocation = (start: Int, count: Int)

    private struct PacketHeader {
        let tag: UInt8
        let bodyStart: Int
        let bodyLength: Int
    }

    /// Parses the packet header at `offset` and returns the packet tag and the location of its body.
    private static func readPacketHeader(_ bytes: [UInt8], at offset: Int) -> PacketHeader? {
        guard offset < bytes.count, bytes[offset] & 0x80 != 0 else {
            return nil
        }
        let header = bytes[offset]
        let isOpenPGPFormat = header & 0x40 != 0
        let tag = isOpenPGPFormat ? header & 0x3F : (header >> 2) & 0x0F
        let length = isOpenPGPFormat ? readOpenPGPFormatLength(bytes, at: offset + 1) : readLegacyFormatLength(bytes, at: offset + 1, lengthType: header & 0x03)

        guard let length, length.start + length.count <= bytes.count else {
            return nil
        }
        return PacketHeader(tag: tag, bodyStart: length.start, bodyLength: length.count)
    }

    /// Returns the start and length of a packet body that has an OpenPGP format length at `offset`.
    private static func readOpenPGPFormatLength(_ bytes: [UInt8], at offset: Int) -> BodyLocation? {
        guard let first = readNumber(bytes, at: offset, size: 1) else {
            return nil
        }
        switch first {
        case 0 ..< 192:
            return (start: offset + 1, count: first)
        case 192 ..< 224:
            return readNumber(bytes, at: offset + 1, size: 1).map { (start: offset + 2, count: ((first - 192) << 8) + $0 + 192) }
        case 255:
            return readNumber(bytes, at: offset + 1, size: 4).map { (start: offset + 5, count: $0) }
        default:
            // Partial body lengths are not allowed for session key packets.
            return nil
        }
    }

    /// Returns the start and length of a packet body that has a legacy format length at `offset`.
    private static func readLegacyFormatLength(_ bytes: [UInt8], at offset: Int, lengthType: UInt8) -> BodyLocation? {
        let sizes = [1, 2, 4] // Length type 3 (indeterminate length) is not supported.
        guard lengthType < sizes.count else {
            return nil
        }
        let size = sizes[Int(lengthType)]
        return readNumber(bytes, at: offset, size: size).map { (start: offset + size, count: $0) }
    }

    /// Reads a big-endian number of `size` bytes at `offset`.
    private static func readNumber(_ bytes: [UInt8], at offset: Int, size: Int) -> Int? {
        guard offset + size <= bytes.count else {
            return nil
        }
        return bytes[offset ..< offset + size].reduce(0) { $0 << 8 | Int($1) }
    }
}
