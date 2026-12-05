// NDJSON front end over flarepass-core through UniFFI, for the differential oracle:
// one JSON request per stdin line, one JSON response per stdout line.
import Foundation
import FlarepassShared

while let line = readLine(strippingNewline: true) {
    let request = line.trimmingCharacters(in: .whitespacesAndNewlines)
    if request.isEmpty { continue }
    FileHandle.standardOutput.write(Data((Core.callJSON(request) + "\n").utf8))
}
