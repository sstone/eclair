package fr.acinq.bitcoin.scalacompat

import fr.acinq.bitcoin
import fr.acinq.bitcoin.scalacompat.Crypto.PrivateKey
import fr.acinq.bitcoin.scalacompat.KotlinUtils._
import fr.acinq.bitcoin.scalacompat.Protocol._
import scodec.bits.ByteVector

import java.io.{InputStream, OutputStream}
import scala.jdk.CollectionConverters.{MapHasAsJava, SeqHasAsJava}

/**
 * This is the double hash of a transaction serialized without witness data.
 * Note that this is confusingly called `txid` in some context (e.g. in lightning messages).
 */
case class TxHash(value: ByteVector32) {
  override def toString = value.toString
}

object TxHash {
  def apply(txid: TxId): TxHash = TxHash(txid.value.reverse)

  def fromValidHex(hash: String): TxHash = TxHash(ByteVector32.fromValidHex(hash))
}

/**
 * This contains the same data as [[TxHash]], but encoded with the opposite endianness.
 * Some explorers and bitcoin RPCs use this encoding for their inputs.
 */
case class TxId(value: ByteVector32) {
  override def toString = value.toString
}

object TxId {
  def apply(hash: TxHash): TxId = TxId(hash.value.reverse)

  def fromValidHex(txid: String): TxId = TxId(ByteVector32.fromValidHex(txid))
}

object OutPoint extends BtcSerializer[OutPoint] {
  def apply(tx: Transaction, index: Long): OutPoint = OutPoint(tx.hash, index)

  def apply(txid: TxId, index: Long): OutPoint = OutPoint(TxHash(txid), index)

  override def read(input: InputStream, protocolVersion: Long): OutPoint = kmp2scala(fr.acinq.bitcoin.OutPoint.read(InputStreamWrapper(input), protocolVersion))

  override def write(input: OutPoint, out: OutputStream, protocolVersion: Long): Unit = fr.acinq.bitcoin.OutPoint.write(scala2kmp(input), OutputStreamWrapper(out), protocolVersion)
}

/**
 * An OutPoint is a reference to a specific output in a specific transaction.
 *
 * @param hash  sha256(sha256(tx)) where tx is the transaction we want to refer to.
 * @param index index of the output in tx that we want to refer to.
 */
case class OutPoint(hash: TxHash, index: Long) extends BtcSerializable[OutPoint] {
  // The genesis block contains inputs with index = -1, so we cannot require it to be >= 0
  require(index >= -1)

  val txid: TxId = TxId(hash)

  override def toString = s"$txid:$index"

  override def serializer: BtcSerializer[OutPoint] = OutPoint
}

object TxIn extends BtcSerializer[TxIn] {
  def apply(outPoint: OutPoint, signatureScript: Seq[ScriptElt], sequence: Long): TxIn = new TxIn(outPoint, Script.write(signatureScript), sequence)

  override def read(input: InputStream, protocolVersion: Long): TxIn = kmp2scala(fr.acinq.bitcoin.TxIn.read(InputStreamWrapper(input), protocolVersion))

  override def write(input: TxIn, out: OutputStream, protocolVersion: Long): Unit = fr.acinq.bitcoin.TxIn.write(scala2kmp(input), OutputStreamWrapper(out), protocolVersion)

  override def validate(input: TxIn): Unit = {
    require(input.signatureScript.length <= bitcoin.Script.MAX_SCRIPT_ELEMENT_SIZE, s"signature script is ${input.signatureScript.length} bytes, limit is ${bitcoin.Script.MAX_SCRIPT_ELEMENT_SIZE} bytes")
  }

  val SEQUENCE_FINAL: Long = fr.acinq.bitcoin.TxIn.SEQUENCE_FINAL
}

/**
 * Transaction input
 *
 * @param outPoint        Previous output transaction reference
 * @param signatureScript Signature script which should match the public key script of the output that we want to spend
 * @param sequence        Transaction version as defined by the sender. Intended for "replacement" of transactions when
 *                        information is updated before inclusion into a block. Repurposed for OP_CSV (see BIPs 68 & 112)
 * @param witness         Transaction witness (i.e. what is in sig script for standard transactions).
 */
case class TxIn(outPoint: OutPoint, signatureScript: ByteVector, sequence: Long, witness: ScriptWitness = ScriptWitness.empty) extends BtcSerializable[TxIn] {
  def weight(): Int = scala2kmp(this).weight()

  override def serializer: BtcSerializer[TxIn] = TxIn
}

object TxOut extends BtcSerializer[TxOut] {
  def apply(amount: Satoshi, publicKeyScript: Seq[ScriptElt]): TxOut = new TxOut(amount, Script.write(publicKeyScript))

  override def read(input: InputStream, protocolVersion: Long): TxOut = kmp2scala(fr.acinq.bitcoin.TxOut.read(InputStreamWrapper(input), protocolVersion))

  override def write(input: TxOut, out: OutputStream, protocolVersion: Long): Unit = fr.acinq.bitcoin.TxOut.write(scala2kmp(input), OutputStreamWrapper(out), protocolVersion)

  override def validate(input: TxOut): Unit = {
    import input._
    require(amount.toLong >= 0, s"invalid txout amount: $amount")
    require(amount.toLong <= BtcAmount.MaxMoney, s"invalid txout amount: $amount")
    require(publicKeyScript.length < bitcoin.Script.MAX_SCRIPT_ELEMENT_SIZE, s"public key script is ${publicKeyScript.length} bytes, limit is ${bitcoin.Script.MAX_SCRIPT_ELEMENT_SIZE} bytes")
  }
}

/**
 * Transaction output
 *
 * @param amount          amount in Satoshis
 * @param publicKeyScript public key script which sets the conditions for spending this output
 */
case class TxOut(amount: Satoshi, publicKeyScript: ByteVector) extends BtcSerializable[TxOut] {
  def weight(): Int = scala2kmp(this).weight()

  override def serializer: BtcSerializer[TxOut] = TxOut
}

object ScriptWitness extends BtcSerializer[ScriptWitness] {
  val empty: ScriptWitness = ScriptWitness(Seq.empty[ByteVector])

  override def write(t: ScriptWitness, out: OutputStream, protocolVersion: Long): Unit = fr.acinq.bitcoin.ScriptWitness.write(scala2kmp(t), OutputStreamWrapper(out), protocolVersion)

  override def read(in: InputStream, protocolVersion: Long): ScriptWitness = kmp2scala(fr.acinq.bitcoin.ScriptWitness.read(InputStreamWrapper(in), protocolVersion))
}

/**
 * a script witness is just a stack of data
 * there is one script witness per transaction input
 *
 * @param stack items to be pushed on the stack
 */
case class ScriptWitness(stack: Seq[ByteVector]) extends BtcSerializable[ScriptWitness] {
  def isNull: Boolean = stack.isEmpty

  override def serializer: BtcSerializer[ScriptWitness] = ScriptWitness
}

object Transaction extends BtcSerializer[Transaction] {
  override def read(input: InputStream, protocolVersion: Long): Transaction = {
    val tx = fr.acinq.bitcoin.Transaction.read(InputStreamWrapper(input), protocolVersion)
    tx
  }

  override def write(tx: Transaction, out: OutputStream, protocolVersion: Long): Unit = {
    fr.acinq.bitcoin.Transaction.write(tx, OutputStreamWrapper(out), protocolVersion)
  }

  override def validate(input: Transaction): Unit = {
    fr.acinq.bitcoin.Transaction.validate(input)
  }

  def weight(tx: Transaction, protocolVersion: Long = PROTOCOL_VERSION): Int = tx.kmp.weight(protocolVersion)

  /**
   * @param sig ECDSA signature in compact format
   * @param sighashType signature hash type, which will be appended to the signature
   * @return an ECDSA signature in the format used in transaction witnesses: DER encoded followed by a sighash byte
   */
  def encodeWitnessEcdsaSig(sig: ByteVector64, sighashType: Int): ByteVector = ByteVector.view(fr.acinq.bitcoin.Transaction.encodeWitnessEcdsaSig(sig, sighashType))
}

/**
 * Transaction
 *
 * @param version  Transaction data format version
 * @param txIn     Transaction inputs
 * @param txOut    Transaction outputs
 * @param lockTime The block number or timestamp at which this transaction is locked
 */
case class Transaction(version: Long, txIn: Seq[TxIn], txOut: Seq[TxOut], lockTime: Long) extends BtcSerializable[Transaction] {
  lazy val kmp: fr.acinq.bitcoin.Transaction = new fr.acinq.bitcoin.Transaction(version, txIn.map(scala2kmp).asJava, txOut.map(scala2kmp).asJava, lockTime)

  // standard transaction hash, used to identify transactions (in transactions outputs for example)
  lazy val hash: TxHash = kmp.getHash
  lazy val txid: TxId = TxId(hash)
  // witness transaction hash that includes witness data. used to compute the witness commitment included in the coinbase
  // transaction of segwit blocks
  lazy val whash: ByteVector32 = Crypto.hash256(Transaction.write(this))
  lazy val wtxid: ByteVector32 = whash.reverse
  lazy val bin: ByteVector = Transaction.write(this)

  // this is much easier to use than Scala's default toString
  override def toString: String = bin.toHex

  def updateWitness(i: Int, witness: ScriptWitness): Transaction = this.copy(txIn = txIn.updated(i, txIn(i).copy(witness = witness)))

  /**
   *
   * @param input input to add the tx
   * @return a new transaction which includes the newly added input
   */
  def addInput(input: TxIn): Transaction = this.copy(txIn = this.txIn :+ input)

  /**
   *
   * @param output output to add to the tx
   * @return a new transaction which includes the newly added output
   */
  def addOutput(output: TxOut): Transaction = this.copy(txOut = this.txOut :+ output)

  def weight(protocolVersion: Long = PROTOCOL_VERSION): Int = kmp.weight(protocolVersion)

  /**
   * hash a tx for signing
   *
   * @param inputIndex           index of the tx input that is being processed
   * @param previousOutputScript public key script of the output claimed by this tx input
   * @param sighashType          signature hash type
   * @param amount               amount of the output claimed by this input
   * @return a hash which can be used to sign the referenced tx input
   */
  def hashForSigning(inputIndex: Int, previousOutputScript: ByteVector, sighashType: Int, amount: Satoshi, signatureVersion: Int): ByteVector32 = {
    ByteVector32(ByteVector.view(kmp.hashForSigning(inputIndex, previousOutputScript.toArrayUnsafe, sighashType, amount, signatureVersion)))
  }

  /**
   * hash a tx for signing
   *
   * @param inputIndex           index of the tx input that is being processed
   * @param previousOutputScript public key script of the output claimed by this tx input
   * @param sighashType          signature hash type
   * @param amount               amount of the output claimed by this input
   * @return a hash which can be used to sign the referenced tx input
   */
  def hashForSigning(inputIndex: Int, previousOutputScript: Seq[ScriptElt], sighashType: Int, amount: Satoshi, signatureVersion: Int): ByteVector32 =
    hashForSigning(inputIndex, Script.write(previousOutputScript), sighashType, amount, signatureVersion)

  def hashForSigning(inputIndex: Int, previousOutputScript: ByteVector, sighashType: Int): ByteVector32 =
    ByteVector32(ByteVector.view(kmp.hashForSigning(inputIndex, previousOutputScript.toArrayUnsafe, sighashType)))

  /** Use this function when spending a taproot key path. */
  def hashForSigningTaprootKeyPath(inputIndex: Int, inputs: Seq[TxOut], sighashType: Int, annex_opt: Option[ByteVector] = None): ByteVector32 = {
    kmp.hashForSigningTaprootKeyPath(inputIndex, spentOutputs(inputs), sighashType, annex_opt.map(scala2kmp).orNull)
  }

  /** Use this function when spending a taproot script path. */
  def hashForSigningTaprootScriptPath(inputIndex: Int, inputs: Seq[TxOut], sighashType: Int, tapleaf: ByteVector32, annex_opt: Option[ByteVector] = None): ByteVector32 = {
    kmp.hashForSigningTaprootScriptPath(inputIndex, spentOutputs(inputs), sighashType, scala2kmp(tapleaf), annex_opt.map(scala2kmp).orNull)
  }

  /**
   * sign a tx input
   *
   * @param inputIndex           index of the tx input that is being processed
   * @param previousOutputScript public key script of the output claimed by this tx input
   * @param sighashType          signature hash type, which will be appended to the signature
   * @param amount               amount of the output claimed by this tx input
   * @param signatureVersion     signature version (1: segwit, 0: pre-segwit)
   * @param privateKey           private key
   * @return the encoded signature of this tx for this specific tx input in compact 64 bytes format
   */
  def signInputCompact(inputIndex: Int, previousOutputScript: ByteVector, sighashType: Int, amount: Satoshi, signatureVersion: Int, privateKey: PrivateKey): ByteVector64 = {
    kmp.signInputCompact(inputIndex, scala2kmp(previousOutputScript), sighashType, amount, signatureVersion, privateKey.priv)
  }

  /**
   * sign a tx input
   *
   * @param inputIndex           index of the tx input that is being processed
   * @param previousOutputScript public key script of the output claimed by this tx input
   * @param sighashType          signature hash type, which will be appended to the signature
   * @param amount               amount of the output claimed by this tx input
   * @param signatureVersion     signature version (1: segwit, 0: pre-segwit)
   * @param privateKey           private key
   * @return the encoded signature of this tx for this specific tx input in compact 64 bytes format
   */
  def signInputCompact(inputIndex: Int, previousOutputScript: Seq[ScriptElt], sighashType: Int, amount: Satoshi, signatureVersion: Int, privateKey: PrivateKey): ByteVector64 =
    signInputCompact(inputIndex, Script.write(previousOutputScript), sighashType, amount, signatureVersion, privateKey)


  /**
   * sign a tx input
   *
   * @param inputIndex           index of the tx input that is being processed
   * @param previousOutputScript public key script of the output claimed by this tx input
   * @param sighashType          signature hash type, which will be appended to the signature
   * @param amount               amount of the output claimed by this tx input
   * @param signatureVersion     signature version (1: segwit, 0: pre-segwit)
   * @param privateKey           private key
   * @return the encoded signature of this tx for this specific tx input
   */
  def signInput(inputIndex: Int, previousOutputScript: ByteVector, sighashType: Int, amount: Satoshi, signatureVersion: Int, privateKey: PrivateKey): ByteVector = {
    ByteVector.view(kmp.signInput(inputIndex, scala2kmp(previousOutputScript), sighashType, amount, signatureVersion, privateKey.priv))
  }

  /**
   * sign a tx input
   *
   * @param inputIndex           index of the tx input that is being processed
   * @param previousOutputScript public key script of the output claimed by this tx input
   * @param sighashType          signature hash type, which will be appended to the signature
   * @param amount               amount of the output claimed by this tx input
   * @param signatureVersion     signature version (1: segwit, 0: pre-segwit)
   * @param privateKey           private key
   * @return the encoded signature of this tx for this specific tx input
   */
  def signInput(inputIndex: Int, previousOutputScript: Seq[ScriptElt], sighashType: Int, amount: Satoshi, signatureVersion: Int, privateKey: PrivateKey): ByteVector =
    signInput(inputIndex, Script.write(previousOutputScript), sighashType, amount, signatureVersion, privateKey)

  /**
   * Sign a taproot tx input, using the internal key path.
   *
   * @param privateKey     private key.
   * @param inputIndex     index of the tx input that is being signed.
   * @param inputs         list of all UTXOs spent by this transaction.
   * @param sighashType    signature hash type, which will be appended to the signature (if not default).
   * @param scriptTree_opt tapscript tree of the signed input, if it has script paths.
   * @return the schnorr signature of this tx for this specific tx input.
   */
  def signInputTaprootKeyPath(privateKey: PrivateKey, inputIndex: Int, inputs: Seq[TxOut], sighashType: Int, scriptTree_opt: Option[ScriptTree], annex_opt: Option[ByteVector] = None, auxrand32: Option[ByteVector32] = None): ByteVector64 = {
    kmp.signInputTaprootKeyPath(privateKey, inputIndex, spentOutputs(inputs), sighashType, scriptTree_opt.map(scala2kmp).orNull, annex_opt.map(scala2kmp).orNull, auxrand32.map(scala2kmp).orNull)
  }

  /**
   * Sign a taproot tx input, using one of its script paths.
   *
   * @param privateKey  private key.
   * @param inputIndex  index of the tx input that is being signed.
   * @param inputs      list of all UTXOs spent by this transaction.
   * @param sighashType signature hash type, which will be appended to the signature (if not default).
   * @param tapleaf     tapscript leaf hash of the script that is being spent.
   * @return the schnorr signature of this tx for this specific tx input and the given script leaf.
   */
  def signInputTaprootScriptPath(privateKey: PrivateKey, inputIndex: Int, inputs: Seq[TxOut], sighashType: Int, tapleaf: ByteVector32, annex_opt: Option[ByteVector] = None, auxrand32: Option[ByteVector32] = None): ByteVector64 = {
    kmp.signInputTaprootScriptPath(privateKey, inputIndex, spentOutputs(inputs), sighashType, tapleaf, annex_opt.map(scala2kmp).orNull, auxrand32.map(scala2kmp).orNull)
  }

  def isWitnessStandard(inputs: Map[OutPoint, TxOut]): Boolean = {
    kmp.isWitnessStandard(inputs.map { case (o, t) =>  scala2kmp(o) -> scala2kmp(t) }.asJava)
  }

  def correctlySpends(previousOutputs: Map[OutPoint, TxOut], scriptFlags: Int): Unit = {
    kmp.correctlySpends(previousOutputs.map { case (o, t) => scala2kmp(o) -> scala2kmp(t) }.asJava, scriptFlags)
  }

  def correctlySpends(inputs: Seq[Transaction], scriptFlags: Int): Unit = {
    kmp.correctlySpends(inputs.map(scala2kmp).asJava, scriptFlags)
  }

  override def serializer: BtcSerializer[Transaction] = Transaction

  private def spentOutputs(inputs: Seq[TxOut]): bitcoin.SpentOutputs = new bitcoin.SpentOutputs(inputs.map(scala2kmp).asJava)
}
