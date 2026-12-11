/*
 * Copyright 2026 ACINQ SAS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package fr.acinq.eclair.transactions

import fr.acinq.bitcoin
import fr.acinq.bitcoin.scalacompat.Crypto.{PrivateKey, PublicKey}
import fr.acinq.bitcoin.scalacompat.Crypto.TaprootTweak.KeyPathTweak
import fr.acinq.bitcoin.scalacompat.{ByteVector32, ByteVector64, Crypto, OP_PUSHDATA, Script, ScriptElt, ScriptTree, ScriptWitness}
import fr.acinq.eclair.channel.Helpers.Closing.MutualClose
import fr.acinq.eclair.crypto.keymanager.{CommitmentPublicKeys, LocalCommitmentKeys, RemoteCommitmentKeys}
import fr.acinq.eclair.transactions.Transactions._
import fr.acinq.eclair.{CltvExpiry, CltvExpiryDelta}
import org.scalatest.funsuite.AnyFunSuite
import scodec.bits.ByteVector

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}
import scala.collection.mutable
import scala.io.Source
import scala.util.Try

/**
 * Byte-level snapshot of every script that eclair builds, and of how eclair interprets scripts it parses.
 *
 * This guards refactorings of the script representation (e.g. replacing the scalacompat [[ScriptElt]] classes): any
 * change in the serialized scripts, in the witnesses built from them, or in the results of pattern-matching on parsed
 * scripts makes this test fail and reports which entries changed.
 *
 * The expected values are stored in src/test/resources/script-snapshot.txt. To regenerate it (only when a change is
 * intended), run this test with the environment variable SCRIPT_SNAPSHOT_WRITE=<path to that file>.
 */
class ScriptSnapshotSpec extends AnyFunSuite {

  private val snapshotResource = "/script-snapshot.txt"

  private def priv(i: Int): PrivateKey = PrivateKey(Crypto.sha256(ByteVector(s"script-snapshot-key-$i".getBytes(StandardCharsets.US_ASCII))))

  private def sig(i: Int): ByteVector64 = Crypto.sign(Crypto.sha256(ByteVector(s"script-snapshot-sig-$i".getBytes(StandardCharsets.US_ASCII))), priv(100 + i))

  private val paymentPreimage = Crypto.sha256(ByteVector("script-snapshot-preimage".getBytes(StandardCharsets.US_ASCII)))
  private val paymentHash = Crypto.sha256(paymentPreimage)

  // Two key sets with different orderings, so that both branches of lexicographic sorting are exercised.
  private val keysA = CommitmentPublicKeys(priv(1).publicKey, priv(2).publicKey, priv(3).publicKey, priv(4).publicKey, priv(5).publicKey)
  private val keysB = CommitmentPublicKeys(priv(5).publicKey, priv(4).publicKey, priv(3).publicKey, priv(2).publicKey, priv(1).publicKey)
  private val keySets = Seq("A" -> keysA, "B" -> keysB)

  private val localCommitKeys = LocalCommitmentKeys(priv(1), priv(2).publicKey, priv(6).publicKey, priv(3), priv(4).publicKey, priv(5).publicKey)
  private val remoteCommitKeys = RemoteCommitmentKeys(priv(2), priv(1).publicKey, priv(6).publicKey, priv(4), priv(3).publicKey, priv(5).publicKey)

  // Values chosen to exercise every branch of script number encoding (OP_0, OP_1..OP_16, 1 to 5-byte pushes, sign bit).
  private val numbers: Seq[Long] = Seq(0, 1, 2, 15, 16, 17, 127, 128, 129, 144, 255, 256, 720, 2016, 32767, 32768, 65535, 65536, 8388607, 8388608, 499_999_999, 500_000_000, 2147483647L, 2147483648L, 4294967295L)
  private val delays: Seq[CltvExpiryDelta] = numbers.filter(_ <= 65535).map(n => CltvExpiryDelta(n.toInt))
  private val expiries: Seq[CltvExpiry] = numbers.filter(_ <= 4294967295L).map(n => CltvExpiry(n))

  private val segwitFormats: Seq[CommitmentFormat] = Seq(UnsafeLegacyAnchorOutputsCommitmentFormat, ZeroFeeHtlcTxAnchorOutputsCommitmentFormat, ZeroFeeCommitmentFormat)

  /** Builds all snapshot entries, in a deterministic order. */
  private def computeSnapshot(): Seq[(String, String)] = {
    val entries = mutable.ArrayBuffer.empty[(String, String)]
    // Every script built below is also used as input for the parsing checks.
    val builtScripts = mutable.ArrayBuffer.empty[(String, Seq[ScriptElt])]

    def add(label: String, value: String): Unit = entries += (label -> value)

    def addScript(label: String, script: Seq[ScriptElt]): Unit = {
      add(label, Script.write(script).toHex)
      builtScripts += (label -> script)
    }

    def addLeaf(label: String, leaf: ScriptTree.Leaf): Unit = {
      add(s"$label.script", leaf.getScript.toHex)
      add(s"$label.leafVersion", leaf.getLeafVersion.toString)
      add(s"$label.hash", leaf.hash().toHex)
    }

    def addWitness(label: String, witness: ScriptWitness): Unit = add(label, ScriptWitness.write(witness).toHex)

    // Generic script templates.
    addScript("pay2pkh", Script.pay2pkh(priv(1).publicKey))
    addScript("pay2wpkh", Script.pay2wpkh(priv(1).publicKey))
    addScript("pay2tr.keyPath", Script.pay2tr(priv(1).publicKey.xOnly, KeyPathTweak))
    addScript("pay2anchor", Script.pay2anchor)
    numbers.foreach(n => add(s"encodeNumber.$n", Script.encodeNumber(n).toHex))
    numbers.foreach(n => add(s"encodeNumber.-$n", Script.encodeNumber(-n).toHex))

    // Segwit v0 scripts.
    addScript("multiSig2of2.12", Scripts.multiSig2of2(priv(1).publicKey, priv(2).publicKey))
    addScript("multiSig2of2.21", Scripts.multiSig2of2(priv(2).publicKey, priv(1).publicKey))
    addScript("pay2wsh.multiSig2of2", Script.pay2wsh(Scripts.multiSig2of2(priv(1).publicKey, priv(2).publicKey)))
    addScript("pay2sh.multiSig2of2", Script.pay2sh(Scripts.multiSig2of2(priv(1).publicKey, priv(2).publicKey)))
    addWitness("witness2of2.12", Scripts.witness2of2(sig(1), sig(2), priv(1).publicKey, priv(2).publicKey))
    addWitness("witness2of2.21", Scripts.witness2of2(sig(1), sig(2), priv(2).publicKey, priv(1).publicKey))
    addScript("anchor", Scripts.anchor(priv(1).publicKey))
    keySets.foreach { case (k, keys) =>
      delays.foreach(d => addScript(s"toLocalDelayed.$k.${d.toInt}", Scripts.toLocalDelayed(keys, d)))
      addScript(s"toRemoteDelayed.$k", Scripts.toRemoteDelayed(keys))
      segwitFormats.foreach { format =>
        addScript(s"htlcOffered.$k.$format", Scripts.htlcOffered(keys, paymentHash, format))
        expiries.foreach(e => addScript(s"htlcReceived.$k.$format.${e.toLong}", Scripts.htlcReceived(keys, paymentHash, e, format)))
      }
    }

    // Taproot scripts, script trees and script path witnesses.
    add("musig2Aggregate.12", ByteVector.view(Scripts.Taproot.musig2Aggregate(priv(1).publicKey, priv(2).publicKey).pub.value.toByteArray).toHex)
    add("musig2Aggregate.21", ByteVector.view(Scripts.Taproot.musig2Aggregate(priv(2).publicKey, priv(1).publicKey).pub.value.toByteArray).toHex)
    addLeaf("taproot.anchorScriptTree", Scripts.Taproot.anchorScriptTree)
    addScript("taproot.anchor", Scripts.Taproot.anchor(priv(1).publicKey))
    keySets.foreach { case (k, keys) =>
      delays.foreach { d =>
        val toLocalTree = Scripts.Taproot.toLocalScriptTree(keys, d)
        addLeaf(s"taproot.toLocal.$k.${d.toInt}.localDelayed", toLocalTree.localDelayed)
        addLeaf(s"taproot.toLocal.$k.${d.toInt}.revocation", toLocalTree.revocation)
        add(s"taproot.toLocal.$k.${d.toInt}.treeHash", toLocalTree.scriptTree.hash().toHex)
        addScript(s"taproot.toLocal.$k.${d.toInt}", Scripts.Taproot.toLocal(keys, d))
        addLeaf(s"taproot.htlcDelayed.$k.${d.toInt}.leaf", Scripts.Taproot.htlcDelayedScriptTree(keys, d))
        addScript(s"taproot.htlcDelayed.$k.${d.toInt}", Scripts.Taproot.htlcDelayed(keys, d))
      }
      addLeaf(s"taproot.toRemote.$k.leaf", Scripts.Taproot.toRemoteScriptTree(keys))
      addScript(s"taproot.toRemote.$k", Scripts.Taproot.toRemote(keys))
      val offered = Scripts.Taproot.offeredHtlcScriptTree(keys, paymentHash)
      addLeaf(s"taproot.offeredHtlc.$k.timeout", offered.timeout)
      addLeaf(s"taproot.offeredHtlc.$k.success", offered.success)
      add(s"taproot.offeredHtlc.$k.treeHash", offered.scriptTree.hash().toHex)
      addScript(s"taproot.offeredHtlc.$k.pay2tr", Script.pay2tr(keys.revocationPublicKey.xOnly, offered.scriptTree))
      expiries.foreach { e =>
        val received = Scripts.Taproot.receivedHtlcScriptTree(keys, paymentHash, e)
        addLeaf(s"taproot.receivedHtlc.$k.${e.toLong}.timeout", received.timeout)
        addLeaf(s"taproot.receivedHtlc.$k.${e.toLong}.success", received.success)
        add(s"taproot.receivedHtlc.$k.${e.toLong}.treeHash", received.scriptTree.hash().toHex)
        addScript(s"taproot.receivedHtlc.$k.${e.toLong}.pay2tr", Script.pay2tr(keys.revocationPublicKey.xOnly, received.scriptTree))
      }
    }
    val offeredLocal = Scripts.Taproot.offeredHtlcScriptTree(localCommitKeys.publicKeys, paymentHash)
    val offeredRemote = Scripts.Taproot.offeredHtlcScriptTree(remoteCommitKeys.publicKeys, paymentHash)
    val receivedLocal = Scripts.Taproot.receivedHtlcScriptTree(localCommitKeys.publicKeys, paymentHash, CltvExpiry(800_000))
    val receivedRemote = Scripts.Taproot.receivedHtlcScriptTree(remoteCommitKeys.publicKeys, paymentHash, CltvExpiry(800_000))
    addWitness("taproot.offeredHtlc.witnessTimeout", offeredLocal.witnessTimeout(localCommitKeys, sig(1), sig(2)))
    addWitness("taproot.offeredHtlc.witnessSuccess", offeredRemote.witnessSuccess(remoteCommitKeys, sig(1), paymentPreimage))
    addWitness("taproot.receivedHtlc.witnessSuccess", receivedLocal.witnessSuccess(localCommitKeys, sig(1), sig(2), paymentPreimage))
    addWitness("taproot.receivedHtlc.witnessTimeout", receivedRemote.witnessTimeout(remoteCommitKeys, sig(1)))

    // Opcode <-> code mapping, recorded as "<opcode name> <code it maps back to>".
    (0 to 255).foreach { code =>
      val value = ScriptElt.code2elt(code) match {
        case Some(elt) => s"${elt.getClass.getSimpleName.stripSuffix("$")} ${ScriptElt.elt2code(elt)}"
        case None => "none"
      }
      add(s"code2elt.$code", value)
    }

    // Push data minimality: compare our implementation with bitcoin-kmp's, and snapshot the result.
    val pushData: Seq[(String, ByteVector)] =
      Seq(0, 2, 20, 32, 75, 76, 255, 256, 520, 65535, 65536).map(n => s"size$n" -> ByteVector.fill(n)(0x2a)) ++
        (0 to 255).map(b => s"byte$b" -> ByteVector(b.toByte))
    // Only push opcodes (OP_0 to OP_PUSHDATA4): this is what Script.parse produces in an OP_PUSHDATA, which is the only
    // way eclair uses isMinimal. Outside that range, bitcoin-kmp rejects the input while our implementation accepts it.
    val codes = 0 to 0x4e
    pushData.foreach { case (dataLabel, data) =>
      val results = codes.map { code =>
        val ours = OP_PUSHDATA.isMinimal(data, code)
        val kmp = bitcoin.OP_PUSHDATA.Companion.isMinimal(new bitcoin.ByteVector(data.toArray), code)
        assert(ours == kmp, s"isMinimal mismatch with bitcoin-kmp for data=$dataLabel code=$code")
        if (ours) "1" else "0"
      }
      add(s"isMinimal.$dataLabel", results.mkString)
    }

    // Script construction must round-trip through serialization.
    builtScripts.foreach { case (label, script) =>
      assert(Script.parse(Script.write(script)) == script, s"parse(write(script)) != script for $label")
    }

    // Interpretation of parsed scripts.
    val parseCorpus: Seq[(String, ByteVector)] = builtScripts.toSeq.map { case (label, script) => s"built.$label" -> Script.write(script) } ++ edgeCaseScripts()
    parseCorpus.foreach { case (label, bin) =>
      val parsed = Try(Script.parse(bin))
      val roundTrip = parsed.map(s => if (Script.write(s) == bin) "same" else Script.write(s).toHex).getOrElse("parse-failure")
      val finalScript = for {
        anySegwit <- Seq(false, true)
        opReturn <- Seq(false, true)
      } yield if (MutualClose.isValidFinalScriptPubkey(bin, allowAnySegwit = anySegwit, allowOpReturn = opReturn)) "1" else "0"
      add(s"parse.$label", s"roundTrip=$roundTrip dust=${Scripts.dustLimit(bin).toLong} opReturn=${Scripts.isOpReturn(bin)} finalScript=${finalScript.mkString}")
    }

    entries.toSeq
  }

  /** Scripts that exercise every case (and every boundary) of the pattern matches on parsed scripts. */
  private def edgeCaseScripts(): Seq[(String, ByteVector)] = {
    def push(data: ByteVector): ByteVector = Script.write(OP_PUSHDATA(data) :: Nil)

    def bytes(n: Int): ByteVector = ByteVector.fill(n)(0x11)

    def hex(s: String): ByteVector = ByteVector.fromValidHex(s)
    Seq(
      "empty" -> ByteVector.empty,
      "p2pkh.19" -> (hex("76a9") ++ push(bytes(19)) ++ hex("88ac")),
      "p2pkh.20" -> (hex("76a9") ++ push(bytes(20)) ++ hex("88ac")),
      "p2pkh.21" -> (hex("76a9") ++ push(bytes(21)) ++ hex("88ac")),
      "p2sh.19" -> (hex("a9") ++ push(bytes(19)) ++ hex("87")),
      "p2sh.20" -> (hex("a9") ++ push(bytes(20)) ++ hex("87")),
      "p2sh.21" -> (hex("a9") ++ push(bytes(21)) ++ hex("87")),
      "p2sh.20.nonMinimalPush" -> (hex("a94c14") ++ bytes(20) ++ hex("87")),
      "p2wpkh.19" -> (hex("00") ++ push(bytes(19))),
      "p2wpkh.20" -> (hex("00") ++ push(bytes(20))),
      "p2wpkh.20.trailing" -> (hex("00") ++ push(bytes(20)) ++ hex("00")),
      "p2wsh.31" -> (hex("00") ++ push(bytes(31))),
      "p2wsh.32" -> (hex("00") ++ push(bytes(32))),
      "p2wsh.33" -> (hex("00") ++ push(bytes(33))),
      "witness.v0.2" -> (hex("00") ++ push(bytes(2))),
      "opReturn" -> hex("6a"),
      "opReturn.op0" -> hex("6a00"),
      "opReturn.op1" -> hex("6a51"),
      "opReturn.twoPushes" -> (hex("6a") ++ push(bytes(6)) ++ push(bytes(6))),
      "opReturn.malformed" -> hex("6a4c"),
      "opReturn.pushdata1.6" -> (hex("6a4c06") ++ bytes(6)),
      "opReturn.pushdata1.80" -> (hex("6a4c50") ++ bytes(80)),
      "opReturn.pushdata2.80" -> (hex("6a4d5000") ++ bytes(80)),
      "opReturn.pushdata4.80" -> (hex("6a4e50000000") ++ bytes(80)),
      "opReturn.0x81" -> hex("6a0181"),
      "malformed.push" -> hex("0511"),
      "malformed.pushdata1" -> hex("4c"),
      "malformed.pushdata2" -> hex("4d01"),
      "malformed.pushdata4" -> hex("4e010000"),
    ) ++
      (1 to 16).flatMap(v => Seq(1, 2, 32, 40, 41).map(n => s"witness.v$v.$n" -> (ByteVector((0x50 + v).toByte) ++ push(bytes(n))))) ++
      (0 to 81).map(n => s"opReturn.push.$n" -> (hex("6a") ++ push(bytes(n)))) ++
      (0 to 255).map(b => s"opReturn.byte.$b" -> (hex("6a01") ++ ByteVector(b.toByte))) ++
      (0 to 255).map(b => s"single.$b" -> ByteVector(b.toByte)) ++
      (0 to 255).map(b => s"singleThenZero.$b" -> ByteVector(b.toByte, 0.toByte))
  }

  test("scripts built and parsed by eclair match the snapshot") {
    val actual = computeSnapshot()
    assert(actual.map(_._1).distinct.size == actual.size, "snapshot labels must be unique")
    sys.env.get("SCRIPT_SNAPSHOT_WRITE") match {
      case Some(path) =>
        Files.write(Paths.get(path), actual.map { case (label, value) => s"$label $value" }.mkString("", "\n", "\n").getBytes(StandardCharsets.UTF_8))
        cancel(s"snapshot written to $path, unset SCRIPT_SNAPSHOT_WRITE to check it")
      case None =>
        val stream = getClass.getResourceAsStream(snapshotResource)
        assert(stream != null, s"missing test resource $snapshotResource")
        val source = Source.fromInputStream(stream, "UTF-8")
        val expected = try {
          source.getLines().filter(_.nonEmpty).map { line =>
            val i = line.indexOf(' ')
            line.take(i) -> line.drop(i + 1)
          }.toSeq
        } finally {
          source.close()
        }
        val expectedMap = expected.toMap
        val actualMap = actual.toMap
        val missing = expected.map(_._1).filterNot(actualMap.contains)
        val added = actual.map(_._1).filterNot(expectedMap.contains)
        val changed = actual.collect { case (label, value) if expectedMap.get(label).exists(_ != value) => s"$label: expected ${expectedMap(label)}, got $value" }
        val report = (missing.map(l => s"missing: $l") ++ added.map(l => s"unexpected: $l") ++ changed).take(50)
        assert(report.isEmpty, report.mkString("\n", "\n", "\n"))
        assert(actual.size == expected.size)
    }
  }

}
