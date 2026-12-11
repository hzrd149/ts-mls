import { ClientState, createGroup, joinGroup } from "../../src/clientState.js"
import { createProposal, createSelfRemoveProposal } from "../../src/createMessage.js"
import { Credential } from "../../src/credential.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { CiphersuiteName, ciphersuites } from "../../src/crypto/ciphersuite.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { generateKeyPackage } from "../../src/keyPackage.js"
import { ProposalAdd, ProposalRemove } from "../../src/proposal.js"
import { selfRemoveProposalType } from "../../src/selfRemove.js"
import { checkHpkeKeysMatch } from "../crypto/keyMatch.js"
import {
  cannotMessageAnymore,
  createCommitEnsureNoMutation,
  processMessageEnsureNoMutation,
  testEveryoneCanMessageEveryone,
} from "./common.js"
import { acceptAll } from "../../src/incomingMessageAction.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { wireformats } from "../../src/wireformat.js"
import { unsafeTestingAuthenticationService } from "../../src/authenticationService.js"
import { Capabilities } from "../../src/capabilities.js"
import { defaultCapabilities } from "../../src/defaultCapabilities.js"
import { ValidationError } from "../../src/mlsError.js"
import { MlsContext } from "../../src/mlsContext.js"
import { leafToNodeIndex, toLeafIndex } from "../../src/treemath.js"

test.concurrent.each(Object.keys(ciphersuites))(`SelfRemove Proposal %s`, async (cs) => {
  await selfRemove(cs as CiphersuiteName, true)
  await selfRemove(cs as CiphersuiteName, false)
})

const defaultSuite: CiphersuiteName = "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"

// Non-default proposal types must be supported by every continuing member, so
// members advertise self_remove in their leaf capabilities
function selfRemoveCapabilities(): Capabilities {
  const capabilities = defaultCapabilities()
  return { ...capabilities, proposals: [...capabilities.proposals, selfRemoveProposalType] }
}

interface Setup {
  ctx: MlsContext
  aliceGroup: ClientState
  bobGroup: ClientState
  charlieGroup: ClientState
}

// Alice creates a group and adds Bob and Charlie (leaves 0, 1 and 2)
async function setupGroup(
  cipherSuite: CiphersuiteName,
  publicMessage: boolean,
  charlieCapabilities: Capabilities = selfRemoveCapabilities(),
): Promise<Setup> {
  const impl = await getCiphersuiteImpl(cipherSuite)
  const ctx = { cipherSuite: impl, authService: unsafeTestingAuthenticationService }

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateKeyPackage({
    credential: aliceCredential,
    capabilities: selfRemoveCapabilities(),
    cipherSuite: impl,
  })

  const groupId = new TextEncoder().encode("group1")
  const aliceGroup = await createGroup({
    context: ctx,
    groupId,
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })

  const bob = await generateKeyPackage({
    credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode("bob") },
    capabilities: selfRemoveCapabilities(),
    cipherSuite: impl,
  })
  const charlie = await generateKeyPackage({
    credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode("charlie") },
    capabilities: charlieCapabilities,
    cipherSuite: impl,
  })

  const addBobProposal: ProposalAdd = {
    proposalType: defaultProposalTypes.add,
    add: { keyPackage: bob.publicPackage },
  }
  const addCharlieProposal: ProposalAdd = {
    proposalType: defaultProposalTypes.add,
    add: { keyPackage: charlie.publicPackage },
  }

  const addCommit = await createCommitEnsureNoMutation({
    context: ctx,
    state: aliceGroup,
    wireAsPublicMessage: publicMessage,
    extraProposals: [addBobProposal, addCharlieProposal],
    ratchetTreeExtension: true,
  })

  const bobGroup = await joinGroup({
    context: ctx,
    welcome: addCommit.welcome!.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
  })
  const charlieGroup = await joinGroup({
    context: ctx,
    welcome: addCommit.welcome!.welcome,
    keyPackage: charlie.publicPackage,
    privateKeys: charlie.privatePackage,
  })

  expect(bobGroup.keySchedule.epochAuthenticator).toStrictEqual(addCommit.newState.keySchedule.epochAuthenticator)
  expect(charlieGroup.keySchedule.epochAuthenticator).toStrictEqual(addCommit.newState.keySchedule.epochAuthenticator)

  return { ctx, aliceGroup: addCommit.newState, bobGroup, charlieGroup }
}

// Alice sends a self_remove proposal; Bob and Charlie store it as unapplied
async function aliceProposesSelfRemove(setup: Setup): Promise<Setup> {
  const { ctx } = setup
  const selfRemoveResult = await createSelfRemoveProposal({ context: ctx, state: setup.aliceGroup })
  if (selfRemoveResult.message.wireformat !== wireformats.mls_public_message)
    throw new Error("Expected self_remove to be sent as a PublicMessage")

  const process = async (state: ClientState) =>
    (
      await processMessageEnsureNoMutation({
        context: ctx,
        state,
        message: selfRemoveResult.message,
        callback: acceptAll,
      })
    ).newState

  return {
    ctx,
    aliceGroup: selfRemoveResult.newState,
    bobGroup: await process(setup.bobGroup),
    charlieGroup: await process(setup.charlieGroup),
  }
}

// Alice proposes her own removal with a self_remove proposal (empty body; she is
// the sender). Bob commits it by reference — RFC 9420 §12.2 forbids the committer
// from removing their own leaf, but a self_remove is committed by another member.
// Alice ends up removed; Bob and Charlie converge and can still message.
async function selfRemove(cipherSuite: CiphersuiteName, publicMessage: boolean) {
  const impl = await getCiphersuiteImpl(cipherSuite)
  const preferredWireformat = publicMessage ? wireformats.mls_public_message : wireformats.mls_private_message
  const setup = await setupGroup(cipherSuite, publicMessage)
  const ctx = setup.ctx
  let { aliceGroup, bobGroup, charlieGroup } = setup

  // Alice proposes her own removal via self_remove.
  const selfRemoveResult = publicMessage
    ? await createSelfRemoveProposal({ context: ctx, state: aliceGroup })
    : await createProposal({
        context: ctx,
        state: aliceGroup,
        wireAsPublicMessage: false,
        proposal: { proposalType: selfRemoveProposalType },
      })
  aliceGroup = selfRemoveResult.newState

  if (selfRemoveResult.message.wireformat !== preferredWireformat)
    throw new Error(`Expected ${preferredWireformat} message`)

  bobGroup = (
    await processMessageEnsureNoMutation({
      context: ctx,
      state: bobGroup,
      message: selfRemoveResult.message,
      callback: acceptAll,
    })
  ).newState
  charlieGroup = (
    await processMessageEnsureNoMutation({
      context: ctx,
      state: charlieGroup,
      message: selfRemoveResult.message,
      callback: acceptAll,
    })
  ).newState

  // Bob commits Alice's self_remove (by reference from his unapplied proposals).
  const bobCommit = await createCommitEnsureNoMutation({
    context: ctx,
    state: bobGroup,
    wireAsPublicMessage: publicMessage,
    ratchetTreeExtension: false,
  })
  bobGroup = bobCommit.newState

  if (bobCommit.commit.wireformat !== preferredWireformat) throw new Error(`Expected ${preferredWireformat} message`)

  // Alice processes the commit removing her: she detects she was removed.
  aliceGroup = (
    await processMessageEnsureNoMutation({
      context: ctx,
      state: aliceGroup,
      message: bobCommit.commit,
      callback: acceptAll,
    })
  ).newState
  charlieGroup = (
    await processMessageEnsureNoMutation({
      context: ctx,
      state: charlieGroup,
      message: bobCommit.commit,
      callback: acceptAll,
    })
  ).newState

  expect(bobGroup.unappliedProposals).toEqual({})
  expect(charlieGroup.unappliedProposals).toEqual({})
  // The leaving member detects that the commit removed her
  expect(aliceGroup.groupActiveState).toStrictEqual({ kind: "removedFromGroup" })

  // Alice's leaf (leaf 0) is blank in the remaining members' trees
  const aliceNode = leafToNodeIndex(toLeafIndex(0))
  expect(bobGroup.ratchetTree[aliceNode]).toBeUndefined()
  expect(charlieGroup.ratchetTree[aliceNode]).toBeUndefined()
  expect(charlieGroup.groupContext.treeHash).toStrictEqual(bobGroup.groupContext.treeHash)
  expect(charlieGroup.keySchedule.epochAuthenticator).toStrictEqual(bobGroup.keySchedule.epochAuthenticator)

  await cannotMessageAnymore(aliceGroup, impl)
  await checkHpkeKeysMatch(bobGroup, impl)
  await checkHpkeKeysMatch(charlieGroup, impl)
  await testEveryoneCanMessageEveryone([bobGroup, charlieGroup], impl)
}

test("self_remove cannot be committed inline", async () => {
  const { ctx, bobGroup } = await setupGroup(defaultSuite, true)

  await expect(
    createCommitEnsureNoMutation({
      context: ctx,
      state: bobGroup,
      extraProposals: [{ proposalType: selfRemoveProposalType }],
    }),
  ).rejects.toThrow(new ValidationError("self_remove proposal must be committed by reference by another member"))
})

test("self_remove cannot be committed by the member who proposed it", async () => {
  const { ctx, aliceGroup } = await aliceProposesSelfRemove(await setupGroup(defaultSuite, true))

  await expect(createCommitEnsureNoMutation({ context: ctx, state: aliceGroup })).rejects.toThrow(
    new ValidationError("self_remove proposal must be committed by reference by another member"),
  )
})

test("self_remove and remove of the same leaf cannot be committed together", async () => {
  const { ctx, bobGroup } = await aliceProposesSelfRemove(await setupGroup(defaultSuite, true))

  const removeAlice: ProposalRemove = { proposalType: defaultProposalTypes.remove, remove: { removed: 0 } }

  await expect(
    createCommitEnsureNoMutation({ context: ctx, state: bobGroup, extraProposals: [removeAlice] }),
  ).rejects.toThrow(ValidationError)
})

test("self_remove requires support from all continuing members", async () => {
  // Charlie does not advertise self_remove support
  const { ctx, aliceGroup, bobGroup } = await setupGroup(defaultSuite, true, defaultCapabilities())

  const selfRemoveResult = await createSelfRemoveProposal({ context: ctx, state: aliceGroup })
  const bobWithProposal = (
    await processMessageEnsureNoMutation({ context: ctx, state: bobGroup, message: selfRemoveResult.message })
  ).newState

  await expect(createCommitEnsureNoMutation({ context: ctx, state: bobWithProposal })).rejects.toThrow(
    new ValidationError(`Proposal type ${selfRemoveProposalType} is not supported by all continuing members`),
  )
})
