package fr.acinq.bitcoin.scalacompat

import fr.acinq.bitcoin
import fr.acinq.bitcoin.scalacompat.Crypto.{PublicKey, XonlyPublicKey}
import scodec.bits.ByteVector

/**
 * Script elements are bitcoin-kmp's [[bitcoin.ScriptElt]] classes. This trait is mixed into the scalacompat package
 * object so that they can be used under their usual names, with helpers that use scodec's [[ByteVector]].
 */
trait ScriptElts {

  type ScriptElt = bitcoin.ScriptElt
  type OP_PUSHDATA = bitcoin.OP_PUSHDATA
  type OP_INVALID = bitcoin.OP_INVALID

  // @formatter:off
  val OP_0                  : ScriptElt = bitcoin.OP_0.INSTANCE
  val OP_PUSHDATA1          : ScriptElt = bitcoin.OP_PUSHDATA1.INSTANCE
  val OP_PUSHDATA2          : ScriptElt = bitcoin.OP_PUSHDATA2.INSTANCE
  val OP_PUSHDATA4          : ScriptElt = bitcoin.OP_PUSHDATA4.INSTANCE
  val OP_1NEGATE            : ScriptElt = bitcoin.OP_1NEGATE.INSTANCE
  val OP_RESERVED           : ScriptElt = bitcoin.OP_RESERVED.INSTANCE
  val OP_1                  : ScriptElt = bitcoin.OP_1.INSTANCE
  val OP_2                  : ScriptElt = bitcoin.OP_2.INSTANCE
  val OP_3                  : ScriptElt = bitcoin.OP_3.INSTANCE
  val OP_4                  : ScriptElt = bitcoin.OP_4.INSTANCE
  val OP_5                  : ScriptElt = bitcoin.OP_5.INSTANCE
  val OP_6                  : ScriptElt = bitcoin.OP_6.INSTANCE
  val OP_7                  : ScriptElt = bitcoin.OP_7.INSTANCE
  val OP_8                  : ScriptElt = bitcoin.OP_8.INSTANCE
  val OP_9                  : ScriptElt = bitcoin.OP_9.INSTANCE
  val OP_10                 : ScriptElt = bitcoin.OP_10.INSTANCE
  val OP_11                 : ScriptElt = bitcoin.OP_11.INSTANCE
  val OP_12                 : ScriptElt = bitcoin.OP_12.INSTANCE
  val OP_13                 : ScriptElt = bitcoin.OP_13.INSTANCE
  val OP_14                 : ScriptElt = bitcoin.OP_14.INSTANCE
  val OP_15                 : ScriptElt = bitcoin.OP_15.INSTANCE
  val OP_16                 : ScriptElt = bitcoin.OP_16.INSTANCE
  val OP_NOP                : ScriptElt = bitcoin.OP_NOP.INSTANCE
  val OP_VER                : ScriptElt = bitcoin.OP_VER.INSTANCE
  val OP_IF                 : ScriptElt = bitcoin.OP_IF.INSTANCE
  val OP_NOTIF              : ScriptElt = bitcoin.OP_NOTIF.INSTANCE
  val OP_VERIF              : ScriptElt = bitcoin.OP_VERIF.INSTANCE
  val OP_VERNOTIF           : ScriptElt = bitcoin.OP_VERNOTIF.INSTANCE
  val OP_ELSE               : ScriptElt = bitcoin.OP_ELSE.INSTANCE
  val OP_ENDIF              : ScriptElt = bitcoin.OP_ENDIF.INSTANCE
  val OP_VERIFY             : ScriptElt = bitcoin.OP_VERIFY.INSTANCE
  val OP_RETURN             : ScriptElt = bitcoin.OP_RETURN.INSTANCE
  val OP_TOALTSTACK         : ScriptElt = bitcoin.OP_TOALTSTACK.INSTANCE
  val OP_FROMALTSTACK       : ScriptElt = bitcoin.OP_FROMALTSTACK.INSTANCE
  val OP_2DROP              : ScriptElt = bitcoin.OP_2DROP.INSTANCE
  val OP_2DUP               : ScriptElt = bitcoin.OP_2DUP.INSTANCE
  val OP_3DUP               : ScriptElt = bitcoin.OP_3DUP.INSTANCE
  val OP_2OVER              : ScriptElt = bitcoin.OP_2OVER.INSTANCE
  val OP_2ROT               : ScriptElt = bitcoin.OP_2ROT.INSTANCE
  val OP_2SWAP              : ScriptElt = bitcoin.OP_2SWAP.INSTANCE
  val OP_IFDUP              : ScriptElt = bitcoin.OP_IFDUP.INSTANCE
  val OP_DEPTH              : ScriptElt = bitcoin.OP_DEPTH.INSTANCE
  val OP_DROP               : ScriptElt = bitcoin.OP_DROP.INSTANCE
  val OP_DUP                : ScriptElt = bitcoin.OP_DUP.INSTANCE
  val OP_NIP                : ScriptElt = bitcoin.OP_NIP.INSTANCE
  val OP_OVER               : ScriptElt = bitcoin.OP_OVER.INSTANCE
  val OP_PICK               : ScriptElt = bitcoin.OP_PICK.INSTANCE
  val OP_ROLL               : ScriptElt = bitcoin.OP_ROLL.INSTANCE
  val OP_ROT                : ScriptElt = bitcoin.OP_ROT.INSTANCE
  val OP_SWAP               : ScriptElt = bitcoin.OP_SWAP.INSTANCE
  val OP_TUCK               : ScriptElt = bitcoin.OP_TUCK.INSTANCE
  val OP_CAT                : ScriptElt = bitcoin.OP_CAT.INSTANCE
  val OP_SUBSTR             : ScriptElt = bitcoin.OP_SUBSTR.INSTANCE
  val OP_LEFT               : ScriptElt = bitcoin.OP_LEFT.INSTANCE
  val OP_RIGHT              : ScriptElt = bitcoin.OP_RIGHT.INSTANCE
  val OP_SIZE               : ScriptElt = bitcoin.OP_SIZE.INSTANCE
  val OP_INVERT             : ScriptElt = bitcoin.OP_INVERT.INSTANCE
  val OP_AND                : ScriptElt = bitcoin.OP_AND.INSTANCE
  val OP_OR                 : ScriptElt = bitcoin.OP_OR.INSTANCE
  val OP_XOR                : ScriptElt = bitcoin.OP_XOR.INSTANCE
  val OP_EQUAL              : ScriptElt = bitcoin.OP_EQUAL.INSTANCE
  val OP_EQUALVERIFY        : ScriptElt = bitcoin.OP_EQUALVERIFY.INSTANCE
  val OP_RESERVED1          : ScriptElt = bitcoin.OP_RESERVED1.INSTANCE
  val OP_RESERVED2          : ScriptElt = bitcoin.OP_RESERVED2.INSTANCE
  val OP_1ADD               : ScriptElt = bitcoin.OP_1ADD.INSTANCE
  val OP_1SUB               : ScriptElt = bitcoin.OP_1SUB.INSTANCE
  val OP_2MUL               : ScriptElt = bitcoin.OP_2MUL.INSTANCE
  val OP_2DIV               : ScriptElt = bitcoin.OP_2DIV.INSTANCE
  val OP_NEGATE             : ScriptElt = bitcoin.OP_NEGATE.INSTANCE
  val OP_ABS                : ScriptElt = bitcoin.OP_ABS.INSTANCE
  val OP_NOT                : ScriptElt = bitcoin.OP_NOT.INSTANCE
  val OP_0NOTEQUAL          : ScriptElt = bitcoin.OP_0NOTEQUAL.INSTANCE
  val OP_ADD                : ScriptElt = bitcoin.OP_ADD.INSTANCE
  val OP_SUB                : ScriptElt = bitcoin.OP_SUB.INSTANCE
  val OP_MUL                : ScriptElt = bitcoin.OP_MUL.INSTANCE
  val OP_DIV                : ScriptElt = bitcoin.OP_DIV.INSTANCE
  val OP_MOD                : ScriptElt = bitcoin.OP_MOD.INSTANCE
  val OP_LSHIFT             : ScriptElt = bitcoin.OP_LSHIFT.INSTANCE
  val OP_RSHIFT             : ScriptElt = bitcoin.OP_RSHIFT.INSTANCE
  val OP_BOOLAND            : ScriptElt = bitcoin.OP_BOOLAND.INSTANCE
  val OP_BOOLOR             : ScriptElt = bitcoin.OP_BOOLOR.INSTANCE
  val OP_NUMEQUAL           : ScriptElt = bitcoin.OP_NUMEQUAL.INSTANCE
  val OP_NUMEQUALVERIFY     : ScriptElt = bitcoin.OP_NUMEQUALVERIFY.INSTANCE
  val OP_NUMNOTEQUAL        : ScriptElt = bitcoin.OP_NUMNOTEQUAL.INSTANCE
  val OP_LESSTHAN           : ScriptElt = bitcoin.OP_LESSTHAN.INSTANCE
  val OP_GREATERTHAN        : ScriptElt = bitcoin.OP_GREATERTHAN.INSTANCE
  val OP_LESSTHANOREQUAL    : ScriptElt = bitcoin.OP_LESSTHANOREQUAL.INSTANCE
  val OP_GREATERTHANOREQUAL : ScriptElt = bitcoin.OP_GREATERTHANOREQUAL.INSTANCE
  val OP_MIN                : ScriptElt = bitcoin.OP_MIN.INSTANCE
  val OP_MAX                : ScriptElt = bitcoin.OP_MAX.INSTANCE
  val OP_WITHIN             : ScriptElt = bitcoin.OP_WITHIN.INSTANCE
  val OP_RIPEMD160          : ScriptElt = bitcoin.OP_RIPEMD160.INSTANCE
  val OP_SHA1               : ScriptElt = bitcoin.OP_SHA1.INSTANCE
  val OP_SHA256             : ScriptElt = bitcoin.OP_SHA256.INSTANCE
  val OP_HASH160            : ScriptElt = bitcoin.OP_HASH160.INSTANCE
  val OP_HASH256            : ScriptElt = bitcoin.OP_HASH256.INSTANCE
  val OP_CODESEPARATOR      : ScriptElt = bitcoin.OP_CODESEPARATOR.INSTANCE
  val OP_CHECKSIG           : ScriptElt = bitcoin.OP_CHECKSIG.INSTANCE
  val OP_CHECKSIGVERIFY     : ScriptElt = bitcoin.OP_CHECKSIGVERIFY.INSTANCE
  val OP_CHECKSIGADD        : ScriptElt = bitcoin.OP_CHECKSIGADD.INSTANCE
  val OP_CHECKMULTISIG      : ScriptElt = bitcoin.OP_CHECKMULTISIG.INSTANCE
  val OP_CHECKMULTISIGVERIFY: ScriptElt = bitcoin.OP_CHECKMULTISIGVERIFY.INSTANCE
  val OP_NOP1               : ScriptElt = bitcoin.OP_NOP1.INSTANCE
  val OP_CHECKLOCKTIMEVERIFY: ScriptElt = bitcoin.OP_CHECKLOCKTIMEVERIFY.INSTANCE
  val OP_CHECKSEQUENCEVERIFY: ScriptElt = bitcoin.OP_CHECKSEQUENCEVERIFY.INSTANCE
  val OP_NOP4               : ScriptElt = bitcoin.OP_NOP4.INSTANCE
  val OP_NOP5               : ScriptElt = bitcoin.OP_NOP5.INSTANCE
  val OP_NOP6               : ScriptElt = bitcoin.OP_NOP6.INSTANCE
  val OP_NOP7               : ScriptElt = bitcoin.OP_NOP7.INSTANCE
  val OP_NOP8               : ScriptElt = bitcoin.OP_NOP8.INSTANCE
  val OP_NOP9               : ScriptElt = bitcoin.OP_NOP9.INSTANCE
  val OP_NOP10              : ScriptElt = bitcoin.OP_NOP10.INSTANCE
  val OP_INVALIDOPCODE      : ScriptElt = bitcoin.OP_INVALIDOPCODE.INSTANCE
  // @formatter:on

  object OP_PUSHDATA {
    def apply(data: ByteVector): OP_PUSHDATA = new bitcoin.OP_PUSHDATA(data.toArray)

    def apply(pub: PublicKey): OP_PUSHDATA = new bitcoin.OP_PUSHDATA(pub.pub)

    def apply(pub: XonlyPublicKey): OP_PUSHDATA = new bitcoin.OP_PUSHDATA(pub.pub)

    def unapply(op: OP_PUSHDATA): Some[(ByteVector, Int)] = Some((ByteVector.view(op.data.toByteArray), op.opCode))

    def isMinimal(data: ByteVector, code: Int): Boolean = if (data.length == 0) code == OP_0.getCode
    else if (data.length == 1 && data(0) >= 1 && data(0) <= 16) code == OP_1.getCode + (data(0) - 1)
    else if (data.length == 1 && data(0) == 0x81.toByte) code == OP_1NEGATE.getCode
    else if (data.length <= 75) code == data.length
    else if (data.length <= 255) code == OP_PUSHDATA1.getCode
    else if (data.length <= 65535) code == OP_PUSHDATA2.getCode
    else true
  }

  object OP_INVALID {
    def apply(code: Int): OP_INVALID = new bitcoin.OP_INVALID(code)

    def unapply(op: OP_INVALID): Some[Int] = Some(op.getCode)
  }

  object ScriptElt {
    // code -> ScriptElt
    def code2elt(code: Int): Option[ScriptElt] = Option(bitcoin.ScriptEltMapping.code2elt.get(code))

    // ScriptElt -> code
    def elt2code(elt: ScriptElt): Int = elt.getCode
  }

}
