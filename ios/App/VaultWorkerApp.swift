#if canImport(SwiftUI) && os(iOS)
import SwiftUI
import FlarepassShared

/// Cloudflare-themed native SwiftUI app (iPhone & iPhone Duo adaptive NavigationSplitView).
@main
struct FlarepassApp: App {
    var body: some Scene {
        WindowGroup {
            VaultRootView()
                .tint(Color(red: 0.965, green: 0.510, blue: 0.122)) // Cloudflare #F6821F
        }
    }
}

struct VaultRootView: View {
    @Environment(\.scenePhase) private var scenePhase
    @State private var searchText = ""
    @State private var selectedItem: VaultItem?
    @State private var items: [VaultItem] = []

    private var filtered: [VaultItem] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return items }
        return items.filter { item in
            item.title.lowercased().contains(q)
                || item.domains.contains(where: { $0.lowercased().contains(q) })
                || (item.username?.lowercased().contains(q) ?? false)
        }
    }

    var body: some View {
        NavigationSplitView {
            List(filtered, selection: $selectedItem) { item in
                HStack(spacing: 10) {
                    if item.preferredForDomain {
                        RoundedRectangle(cornerRadius: 2)
                            .fill(Color(red: 0.965, green: 0.510, blue: 0.122))
                            .frame(width: 3, height: 28)
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.title)
                            .font(.headline)
                        Text(item.username ?? item.domains.first ?? item.type.rawValue)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if item.totp != nil {
                        Text("2FA")
                            .font(.caption2.monospaced().bold())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .overlay(
                                RoundedRectangle(cornerRadius: 4)
                                    .stroke(Color.secondary.opacity(0.4), lineWidth: 1)
                            )
                    }
                }
                .tag(item)
            }
            .navigationTitle("Flarepass")
            .searchable(text: $searchText, prompt: "Search logins, domains, tags")
        } detail: {
            if let item = selectedItem {
                VaultDetailView(item: item)
            } else {
                ContentUnavailableView("Select a Login", systemImage: "key.fill")
            }
        }
        .onAppear {
            let store = KeychainVaultStore()
            if let key = store.loadVaultKey() {
                items = store.loadCachedItems(using: key)
            }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                selectedItem = nil
                items.removeAll(keepingCapacity: false)
            }
        }
    }
}

struct VaultDetailView: View {
    let item: VaultItem
    @State private var revealPassword = false

    var body: some View {
        List {
            Section("Credentials") {
                if let username = item.username {
                    LabeledContent("Username") {
                        Text(username).font(.body.monospaced())
                    }
                }
                if let password = item.password {
                    LabeledContent("Password") {
                        Text(revealPassword ? password : "••••••••••••")
                            .font(.body.monospaced())
                            .onTapGesture { revealPassword.toggle() }
                    }
                }
                if let totp = item.totp {
                    TimelineView(.periodic(from: .now, by: 1.0)) { context in
                        if let live = try? TotpGenerator.generate(
                            config: totp,
                            unixSeconds: UInt64(max(0, context.date.timeIntervalSince1970))
                        ) {
                            LabeledContent("2FA Code") {
                                Text("\(live.code) (\(live.remainingSeconds)s)")
                                    .font(.callout.monospaced().bold())
                                    .foregroundStyle(Color(red: 0.965, green: 0.510, blue: 0.122))
                            }
                        }
                    }
                }
            }
            if !item.domains.isEmpty {
                Section("Domains") {
                    ForEach(item.domains, id: \.self) { domain in
                        Text(domain).font(.body.monospaced())
                    }
                }
            }
        }
        .navigationTitle(item.title)
    }
}
#endif
