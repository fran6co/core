import SwiftUI

@main
struct TunnetExampleApp: App {
    @StateObject private var viewModel = AgentViewModel()

    var body: some Scene {
        WindowGroup {
            ContentView(viewModel: viewModel)
        }
    }
}
