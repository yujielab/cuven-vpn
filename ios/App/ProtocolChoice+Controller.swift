import Foundation

extension VPNController {
    /// The picker's rows: one for a single-protocol code, both on a 2-in-1 server, with live notes.
    var protocolOptions: [ProtocolOption] {
        let options = ProtocolChoice.options(for: server.map {
            ProtocolCode(https3: draftHTTPS3, transport: transport, both: $0.hasBothProtocols, smartMode: smartMode)
        })
        guard server?.hasBothProtocols == true, tunnelRunning else { return options }
        return options.map { option in
            // The running engine could not prepare the other protocol: offer no switch to it.
            let blocked = protocolState?.otherReady == false && option.choice.transport != protocolState?.activeTransport
            var row = blocked && option.reason == nil
                ? ProtocolOption(choice: option.choice, title: option.title, detail: option.detail,
                                 reason: ProtocolSwitch.unavailableReason)
                : option
            row.activeNote = ProtocolChoice.activeNote(
                for: option.choice.transport, state: protocolState, switching: switchingProtocol ? transport : nil
            )
            return row
        }
    }

    /// The selected row.
    var protocolChoice: ProtocolChoice {
        ProtocolChoice.concrete(transport: transport, https3: draftHTTPS3)
    }

    /// On a 2-in-1 server, what a switch does (in re-sign mode, that it waits for 重新连接); nothing to
    /// say with one protocol.
    var protocolPickerNote: String? {
        guard server?.hasBothProtocols == true else { return nil }
        return configurationFromMirror ? ProtocolSwitch.reSignedNote : ProtocolSwitch.explanation
    }

    /// A 2-in-1 server's picker works while connected (a live switch, no restart), but not during
    /// another save or switch.
    var canSwitchProtocol: Bool {
        server?.hasBothProtocols == true && tunnelRunning && idle && !switchingProtocol
            && protocolState?.otherReady != false && !smartMode
    }

    /// A picker choice on a 2-in-1 server: the draft's protocol, and while the tunnel runs a live
    /// switch through the extension (`switchProtocolLive`). Re-sign mode refuses provider messages,
    /// so there the choice takes effect at the next connection (重新连接).
    func selectProtocol(_ choice: ProtocolChoice) {
        guard let server, server.hasBothProtocols, choice.transport != transport, !switchingProtocol,
              choice.transport != .rome || !smartMode else { return }
        draftTransport = choice.transport
        guard tunnelRunning else { return }
        guard !configurationFromMirror else {
            // Never a silent no-op: the choice waits for 重新连接 (the callout offers it).
            showNotice(ProtocolSwitch.reSignedNote)
            return
        }
        Task { await switchProtocolLive(to: choice.transport) }
    }

    /// Whether 传输方式 orders the draft's carriers: Cuven Solomon over HTTPS/3, or a Cuven Rome link
    /// that has both carriers (with one, only that one exists).
    var transportPreferenceApplies: Bool {
        if let rome = server?.rome { return rome.carriers == "qt" }
        return draftHTTPS3
    }

    /// The draft's effective HTTPS/3 flag: smart mode turns it on for Cuven Solomon. 传输方式 applies
    /// to Solomon only while it is set.
    var draftHTTPS3: Bool {
        guard let server else { return false }
        return server.wireGuard != nil && (server.https3 || smartMode)
    }
}
