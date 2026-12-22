// Verify signatures, not approval. Pin the expected account key separately.
import { createHash, createPublicKey, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'

const digest = bytes => 'sha256:' + createHash('sha256').update(bytes).digest('hex')

function readStatement(file, key) {
  const { payloadType, payload, signatures } = JSON.parse(readFileSync(file, 'utf8'))
  const bytes = Buffer.from(payload, 'base64')
  const header = Buffer.from(`DSSEv1 ${Buffer.byteLength(payloadType)} ${payloadType} ${bytes.length} `)
  const keyID = digest(key.export({ type: 'spki', format: 'der' }))
  if (payloadType !== 'application/vnd.in-toto+json' || signatures.length !== 1 ||
      signatures[0].keyid !== keyID || key.asymmetricKeyType !== 'ed25519' ||
      !verify(null, Buffer.concat([header, bytes]), key, Buffer.from(signatures[0].sig, 'base64'))) {
    throw new Error(`Invalid signature or wrong account key: ${file}`)
  }
  const statement = JSON.parse(bytes)
  if (statement._type !== 'https://in-toto.io/Statement/v1' ||
      statement.predicateType !== 'https://quince.sh/attestations/review/v1') {
    throw new Error('Unsupported statement')
  }
  return { digest: digest(bytes), ...statement.predicate }
}

try {
  const [pem, file, original] = process.argv.slice(2)
  if (!file || process.argv.length > 5) throw new Error('Usage: node verify.mjs quince.pem review.json [original.json]')
  const key = createPublicKey(readFileSync(pem))
  const review = readStatement(file, key)
  if (review.claim === 'coverage') {
    if (!original) throw new Error('Also provide the original attestation for this coverage record')
    const source = readStatement(original, key)
    if (!source.reusable || source.reviewId !== review.sourceReviewId || source.digest !== review.sourceStatementDigest ||
        ['repositoryId', 'baseTree', 'headTree', 'policyDigest', 'resultDigest', 'verdict'].some(k => source[k] !== review[k])) {
      throw new Error('Original attestation does not match coverage')
    }
    console.log(`Verified source: ${source.claim} ${source.reviewId}`)
  } else if (original) {
    throw new Error('Only coverage records take an original attestation')
  }
  console.log('Signature verified. Check the repository, commits, policy and verdict before relying on this record.')
  console.log(JSON.stringify(review, null, 2))
} catch (error) {
  console.error(error.message)
  process.exitCode = 1
}
