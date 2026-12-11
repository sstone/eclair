package fr.acinq.bitcoin.scalacompat

import fr.acinq.bitcoin

import scala.jdk.CollectionConverters.SeqHasAsJava

/**
 * Taproot script trees are bitcoin-kmp's [[bitcoin.ScriptTree]] classes. This trait is mixed into the scalacompat
 * package object so that they can be built from scripts using the usual Scala collections.
 */
trait ScriptTrees {

  /** Simple binary tree structure containing taproot spending scripts. */
  type ScriptTree = bitcoin.ScriptTree

  object ScriptTree {
    /**
     * Multiple spending scripts can be placed in the leaves of a taproot tree. When using one of those scripts to spend
     * funds, we only need to reveal that specific script and a merkle proof that it is a leaf of the tree.
     */
    type Leaf = bitcoin.ScriptTree.Leaf
    type Branch = bitcoin.ScriptTree.Branch

    object Leaf {
      // @formatter:off
      def apply(script: Seq[ScriptElt]): Leaf = apply(script, bitcoin.Script.TAPROOT_LEAF_TAPSCRIPT)
      def apply(script: Seq[ScriptElt], leafVersion: Int): Leaf = new bitcoin.ScriptTree.Leaf(script.asJava, leafVersion)
      // @formatter:on
    }

    object Branch {
      def apply(left: ScriptTree, right: ScriptTree): Branch = new bitcoin.ScriptTree.Branch(left, right)
    }
  }

}
