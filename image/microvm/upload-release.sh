#!/bin/bash
# Writes a released file once, through presigned URLs, so the machine that runs this holds no credentials.
#
#   upload-release.sh parts <file> <part bytes> <file of part URLs, one per line> <complete URL>
#   upload-release.sh once <file> <PUT URL>
#
# parts sends the file as a multipart upload, each part of <part bytes> to its UploadPart URL, then completes it with
# If-None-Match: * (signed into the URL), so the object appears whole, and only while its key is free. A single PUT
# carries at most 5 GiB. once is one PUT with If-None-Match: *. Both end well when the key is already there (412):
# a released file is never replaced, and the caller's read-back decides whether it holds these bytes.
set -euo pipefail
fail() {
  echo "ROOTFS-FAILED: $*"
  exit 1
}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

once() {
  local code
  code=$(curl -sS --retry 5 -o /dev/null -w '%{http_code}' -X PUT -H 'If-None-Match: *' -T "$1" "$2") || code=000
  [ "$code" = 200 ] || [ "$code" = 412 ] || fail "the upload of $1 answered $code"
}

parts() {
  local file=$1 bytes=$2 urls=$3 complete=$4
  local size n have i off len code etag tries
  size=$(wc -c < "$file" | tr -d " ")
  n=$(((size + bytes - 1) / bytes))
  [ "$n" -ge 1 ] || n=1
  have=$(grep -c '^https://' "$urls" || true)
  [ "$n" -le "$have" ] || fail "$size bytes need $n parts of $bytes bytes, and $have were presigned; nothing was uploaded"
  printf '<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">' > "$work/complete.xml"
  for i in $(seq 1 "$n"); do
    off=$(((i - 1) * bytes))
    len=$((size - off < bytes ? size - off : bytes))
    # head stops reading before the end for every part but the last, and tail then dies of SIGPIPE: the size check
    # below is what counts.
    (set +o pipefail; tail -c +$((off + 1)) "$file" | head -c "$len") > "$work/part" || true
    [ "$(wc -c < "$work/part" | tr -d " ")" = "$len" ] || fail "part $i of $file came out short"
    code=$(curl -sS --retry 5 -D "$work/headers" -o /dev/null -w '%{http_code}' -X PUT -T "$work/part" \
      "$(sed -n "${i}p" "$urls")") || code=000
    [ "$code" = 200 ] || fail "part $i of $n of $file answered $code"
    etag=$(tr -d '\r' < "$work/headers" | awk 'tolower($1) == "etag:" {print $2}' | tail -1)
    [ -n "$etag" ] || fail "part $i of $n of $file came back without an ETag"
    printf '<Part><PartNumber>%d</PartNumber><ETag>%s</ETag></Part>' "$i" "$etag" >> "$work/complete.xml"
  done
  printf '</CompleteMultipartUpload>' >> "$work/complete.xml"
  rm -f "$work/part"
  # Completing is not repeated blindly: an answer lost after the object was made leaves the upload gone (404), and
  # then the caller's read-back decides. S3 can also answer 200 with an error in the body.
  for tries in 1 2 3; do
    code=$(curl -sS -o "$work/answer" -w '%{http_code}' -X POST -H 'If-None-Match: *' \
      -H 'Content-Type: application/xml' --data-binary @"$work/complete.xml" "$complete") || code=000
    case "$code" in
      200)
        grep -q '<CompleteMultipartUploadResult' "$work/answer" && ! grep -q '<Error>' "$work/answer" && return 0
        code="200 with $(grep -o '<Code>[^<]*</Code>' "$work/answer" | head -1)"
        ;;
      412)
        echo "$file: the key is already there; it is never replaced"
        return 0
        ;;
      404)
        [ "$tries" -gt 1 ] && {
          echo "$file: the upload is gone after an unanswered try; the read-back decides"
          return 0
        }
        ;;
    esac
    case "$code" in 000 | 5*) sleep $((tries * 5)) ;; *) break ;; esac
  done
  fail "completing the upload of $file answered $code"
}

case "${1:-}" in
  parts) parts "$2" "$3" "$4" "$5" ;;
  once) once "$2" "$3" ;;
  *) fail "usage: upload-release.sh parts <file> <part bytes> <part URLs file> <complete URL> | once <file> <URL>" ;;
esac
