@main
struct HostSmoke {
    static func main() throws {
        try runCoreSmoke()
        print("Stade Core Swift smoke passed")
    }
}
