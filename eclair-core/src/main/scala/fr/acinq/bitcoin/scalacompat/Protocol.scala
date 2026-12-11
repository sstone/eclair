package fr.acinq.bitcoin.scalacompat


import scodec.bits._

/**
 * see https://en.bitcoin.it/wiki/Protocol_specification
 */

case class ByteVector32(bytes: ByteVector) {
  require(bytes.size == 32, s"size must be 32 bytes, is ${bytes.size} bytes")

  def reverse: ByteVector32 = ByteVector32(bytes.reverse)

  override def toString: String = bytes.toHex
}

object ByteVector32 {
  val Zeroes: ByteVector32 = ByteVector32(hex"0000000000000000000000000000000000000000000000000000000000000000")
  val One: ByteVector32 = ByteVector32(hex"0100000000000000000000000000000000000000000000000000000000000000")

  def fromValidHex(str: String): ByteVector32 = ByteVector32(ByteVector.fromValidHex(str))

  implicit def byteVector32toByteVector(h: ByteVector32): ByteVector = h.bytes
}

case class ByteVector64(bytes: ByteVector) {
  require(bytes.size == 64, s"size must be 64 bytes, is ${bytes.size} bytes")

  override def toString: String = bytes.toHex
}

object ByteVector64 {
  val Zeroes: ByteVector64 = ByteVector64(hex"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")

  def fromValidHex(str: String): ByteVector64 = ByteVector64(ByteVector.fromValidHex(str))

  implicit def byteVector64toByteVector(h: ByteVector64): ByteVector = h.bytes
}


trait BtcSerializer[T] {
  /** Deserialize a value from its binary representation (trailing bytes are ignored). */
  def read(in: Array[Byte]): T

  /** Deserialize a value from its hex-encoded binary representation. */
  def read(in: String): T = read(ByteVector.fromValidHex(in).toArrayUnsafe)

  /** Serialize a value to its binary representation. */
  def write(t: T): ByteVector
}
