package device

import "encoding/binary"

func mixInitiationHeader(hash *[32]byte, msg *MessageInitiation) {
	var header [25]byte
	copy(header[:], "initiator-header\x00")
	binary.LittleEndian.PutUint32(header[17:], msg.Type)
	binary.LittleEndian.PutUint32(header[21:], msg.Sender)
	mixHash(hash, hash, header[:])
}

func mixResponseHeader(hash *[32]byte, msg *MessageResponse) {
	var header [29]byte
	copy(header[:], "responder-header\x00")
	binary.LittleEndian.PutUint32(header[17:], msg.Type)
	binary.LittleEndian.PutUint32(header[21:], msg.Sender)
	binary.LittleEndian.PutUint32(header[25:], msg.Receiver)
	mixHash(hash, hash, header[:])
}
