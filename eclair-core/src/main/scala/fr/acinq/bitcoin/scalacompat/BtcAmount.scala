package fr.acinq.bitcoin.scalacompat

import fr.acinq.bitcoin.scalacompat.BtcAmount.{btcFormat, milliBtcFormat}

import java.text.{DecimalFormat, DecimalFormatSymbols}
import java.util.Locale

sealed trait BtcAmount

case class Satoshi(private val underlying: Long) extends BtcAmount with Ordered[Satoshi] {
  // @formatter:off
  def +(other: Satoshi): Satoshi = Satoshi(underlying + other.underlying)
  def -(other: Satoshi): Satoshi = Satoshi(underlying - other.underlying)
  def unary_- : Satoshi = Satoshi(-underlying)
  def *(m: Long): Satoshi = Satoshi(underlying * m)
  def *(m: Double): Satoshi = Satoshi((underlying * m).toLong)
  def /(d: Long): Satoshi = Satoshi(underlying / d)
  def compare(other: Satoshi): Int = underlying.compare(other.underlying)
  def max(other: BtcAmount): Satoshi = other match {
    case other: Satoshi => if (underlying > other.underlying) this else other
    case other: MilliBtc => if (underlying > other.toSatoshi.underlying) this else other.toSatoshi
    case other: Btc => if (underlying > other.toSatoshi.underlying) this else other.toSatoshi
  }
  def min(other: BtcAmount): Satoshi = other match {
    case other: Satoshi => if (underlying < other.underlying) this else other
    case other: MilliBtc => if (underlying < other.toSatoshi.underlying) this else other.toSatoshi
    case other: Btc => if (underlying < other.toSatoshi.underlying) this else other.toSatoshi
  }
  def toBtc: Btc = Btc(BigDecimal(underlying) / BtcAmount.Coin)
  def toMilliBtc: MilliBtc = toBtc.toMilliBtc
  def toLong: Long = underlying
  override def toString = s"$underlying sat"
  // @formatter:on
}

case class MilliBtc(private val underlying: BigDecimal) extends BtcAmount with Ordered[MilliBtc] {
  // @formatter:off
  def compare(other: MilliBtc): Int = underlying.compare(other.underlying)
  def toBtc: Btc = Btc(underlying / 1000)
  def toSatoshi: Satoshi = toBtc.toSatoshi
  def toDouble: Double = underlying.toDouble
  override def toString = s"${milliBtcFormat.format(underlying)} mBTC"
  // @formatter:on
}

case class Btc(private val underlying: BigDecimal) extends BtcAmount with Ordered[Btc] {
  require(underlying.abs <= 21e6, "amount must not be greater than 21 millions")

  // @formatter:off
  def +(other: Btc): Btc = Btc(underlying + other.underlying)
  def -(other: Btc): Btc = Btc(underlying - other.underlying)
  def unary_- : Btc = Btc(-underlying)
  def *(m: Double): Btc = Btc(underlying * m)
  def compare(other: Btc): Int = underlying.compare(other.underlying)
  def toMilliBtc: MilliBtc = MilliBtc(underlying * 1000)
  def toSatoshi: Satoshi = Satoshi((underlying * BtcAmount.Coin).toLong)
  def toBigDecimal: BigDecimal = underlying
  def toDouble: Double = underlying.toDouble
  override def toString = s"${btcFormat.format(underlying)} BTC"
  // @formatter:on
}

object BtcAmount {
  val Coin = 100000000L
  val milliBtcFormat = new DecimalFormat("#.#####", new DecimalFormatSymbols(Locale.US))
  val btcFormat = new DecimalFormat("#.########", new DecimalFormatSymbols(Locale.US))
}
