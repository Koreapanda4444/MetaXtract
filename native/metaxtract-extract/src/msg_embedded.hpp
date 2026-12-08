#pragma once

// Included after MsgState. A virtual standalone CFB retains all reachable MSG
// subtree streams; it never pretends its rewritten bytes were contiguous input.
namespace metaxtract::native::formats {
inline std::vector<std::uint8_t> msg_embedded_copy(Reader& reader, const MsgState& state, const std::string& root) {
    struct Node final {
        std::string name, path;
        std::uint32_t parent = 0, left = 0xffffffffU, right = 0xffffffffU, child = 0xffffffffU, start = 0xfffffffeU;
        std::uint8_t kind = 2, color = 1;
        std::vector<std::uint8_t> bytes;
    };
    const auto charge = [&](const std::uint64_t n) {
        if (!reader.context.budget().reserve_allocation(n)) { throw Failure{ParseStatus::Internal, "Embedded MSG serialization allocation exceeded", 0}; }
    };
    std::vector<Node> nodes;
    charge(512); nodes.push_back({"Root Entry", root, 0, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xfffffffeU, 5, 1, {}});
    std::map<std::string, std::uint32_t> ids{{root, 0}};
    const auto add_name = [&](const std::string& name) {
        if (name.empty() || name.size() > 31 || std::any_of(name.begin(), name.end(), [](const unsigned char c) { return c < 0x20 || c >= 0x7f; })) {
            throw Failure{ParseStatus::Unsupported, "Embedded MSG storage export requires supported ASCII CFB names; raw subtree remains available", 0};
        }
    };
    for (const auto& [path, name] : state.storages) {
        if (!path.starts_with(root + "/")) { continue; }
        add_name(name); reader.entry(); reader.checkpoint(); charge(512 + path.size());
        const auto slash = path.rfind('/');
        const auto parent = ids.find(path.substr(0, slash));
        if (parent == ids.end()) { throw Failure{ParseStatus::Malformed, "Embedded MSG storage parent is missing", 0}; }
        const auto index = static_cast<std::uint32_t>(nodes.size());
        ids.emplace(path, index);
        nodes.push_back({name, path, parent->second, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xfffffffeU, 1, 1, {}});
    }
    for (const auto& stream : state.streams) {
        if (stream.storage != root && !stream.storage.starts_with(root + "/")) { continue; }
        add_name(stream.name); reader.entry(); reader.checkpoint();
        const auto parent = ids.find(stream.storage);
        if (parent == ids.end()) { throw Failure{ParseStatus::Malformed, "Embedded MSG stream parent is missing", 0}; }
        charge(512 + stream.bytes.size());
        auto bytes = stream.bytes;
        if (stream.storage == root && stream.name == "__properties_version1.0") {
            if (bytes.size() < 24 || (bytes.size() - 24) % 16 != 0) { throw Failure{ParseStatus::Malformed, "Invalid embedded message property stream header", 0}; }
            bytes.insert(bytes.begin() + 24, 8, 0);
        }
        nodes.push_back({stream.name, {}, parent->second, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xfffffffeU, 2, 1, std::move(bytes)});
    }
    // Embedded MSGs can share the enclosing root's named property map. Preserve
    // it in the exported virtual file if this subtree has no map of its own.
    const auto map_name = std::string("__nameid_version1.0"), map_path = root + "/" + path_component(map_name);
    if (!ids.contains(map_path)) {
        const auto original_map = "/" + path_component(map_name);
        if (state.storages.contains(original_map)) {
            const auto map_index = static_cast<std::uint32_t>(nodes.size());
            charge(512); nodes.push_back({map_name, map_path, 0, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xfffffffeU, 1, 1, {}});
            for (const auto& stream : state.streams) {
                if (stream.storage == original_map) {
                    add_name(stream.name); charge(512 + stream.bytes.size());
                    nodes.push_back({stream.name, {}, map_index, 0xffffffffU, 0xffffffffU, 0xffffffffU, 0xfffffffeU, 2, 1, stream.bytes});
                }
            }
        }
    }
    for (std::size_t parent = 0; parent < nodes.size(); ++parent) {
        if (nodes[parent].kind == 2) { continue; }
        std::vector<std::uint32_t> children;
        for (std::size_t i = 1; i < nodes.size(); ++i) { if (nodes[i].parent == parent) { charge(8); children.push_back(static_cast<std::uint32_t>(i)); } }
        const auto upper = [](const std::string& name) { auto result = name; for (auto& c : result) { if (c >= 'a' && c <= 'z') { c = static_cast<char>(c - 'a' + 'A'); } } return result; };
        std::sort(children.begin(), children.end(), [&](const auto a, const auto b) { return nodes[a].name.size() != nodes[b].name.size() ? nodes[a].name.size() < nodes[b].name.size() : upper(nodes[a].name) < upper(nodes[b].name); });
        for (std::size_t i = 1; i < children.size(); ++i) { if (upper(nodes[children[i - 1]].name) == upper(nodes[children[i]].name)) { throw Failure{ParseStatus::Malformed, "Duplicate embedded MSG directory names", 0}; } }
        unsigned deepest = 0;
        const auto tree = [&](auto&& self, const std::size_t begin, const std::size_t end, const unsigned depth, const bool paint) -> std::uint32_t {
            if (begin == end) { return 0xffffffffU; }
            const auto middle = begin + (end - begin) / 2;
            auto& node = nodes[children[middle]];
            if (paint) { node.color = depth != 0 && depth == deepest ? 0 : 1; }
            else { deepest = std::max(deepest, depth); }
            node.left = self(self, begin, middle, depth + 1, paint); node.right = self(self, middle + 1, end, depth + 1, paint);
            return children[middle];
        };
        nodes[parent].child = tree(tree, 0, children.size(), 0, false);
        static_cast<void>(tree(tree, 0, children.size(), 0, true));
    }
    std::vector<std::uint8_t> mini;
    std::vector<std::uint32_t> mini_fat;
    std::uint64_t normal_sectors = 0;
    for (auto& node : nodes) {
        if (node.kind != 2 || node.bytes.empty()) { continue; }
        if (!reader.context.budget().check_member_size(node.bytes.size())) { throw Failure{ParseStatus::Internal, "Embedded MSG stream member limit exceeded", 0}; }
        if (node.bytes.size() >= 4096) { normal_sectors += (node.bytes.size() + 511) / 512; continue; }
        const auto count = (node.bytes.size() + 63) / 64;
        charge(count * 68); node.start = static_cast<std::uint32_t>(mini_fat.size());
        for (std::size_t i = 0; i < count; ++i) { mini_fat.push_back(i + 1 == count ? 0xfffffffeU : static_cast<std::uint32_t>(mini_fat.size() + 1)); }
        mini.insert(mini.end(), node.bytes.begin(), node.bytes.end()); mini.resize(mini_fat.size() * 64, 0);
    }
    const auto directories = (nodes.size() * 128 + 511) / 512, minis = (mini.size() + 511) / 512, minifats = (mini_fat.size() * 4 + 511) / 512;
    const auto content_sectors = directories + normal_sectors + minis + minifats;
    std::uint64_t fats = 1;
    while (fats * 128 < content_sectors + fats) { ++fats; }
    if (fats > 109 || content_sectors + fats > 0xfffffffaU) { throw Failure{ParseStatus::Unsupported, "Embedded MSG exceeds bounded CFB export FAT capacity", 0}; }
    const auto output_size = (1 + content_sectors + fats) * 512;
    if (!reader.context.budget().check_member_size(output_size)) { throw Failure{ParseStatus::Internal, "Embedded MSG output member limit exceeded", 0}; }
    charge(output_size + fats * 512);
    std::vector<std::uint8_t> output(static_cast<std::size_t>(output_size), 0);
    std::vector<std::uint32_t> fat(static_cast<std::size_t>(fats * 128), 0xffffffffU);
    const auto put = [&](const std::uint64_t at, const std::uint64_t value, const unsigned width) {
        for (unsigned i = 0; i < width; ++i) { output[static_cast<std::size_t>(at + i)] = static_cast<std::uint8_t>(value >> (i * 8U)); }
    };
    const auto chain = [&](const std::uint64_t first, const std::uint64_t length) {
        for (std::uint64_t i = 0; i < length; ++i) { fat[static_cast<std::size_t>(first + i)] = i + 1 == length ? 0xfffffffeU : static_cast<std::uint32_t>(first + i + 1); }
    };
    std::copy_n("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 8, output.begin());
    put(24, 0x3e, 2); put(26, 3, 2); put(28, 0xfffe, 2); put(30, 9, 2); put(32, 6, 2);
    put(44, fats, 4); put(48, 0, 4); put(56, 4096, 4); put(68, 0xfffffffeU, 4);
    for (std::uint64_t i = 0; i < 109; ++i) { put(76 + i * 4, i < fats ? content_sectors + i : 0xffffffffU, 4); }
    chain(0, directories);
    std::uint64_t cursor = directories;
    for (auto& node : nodes) {
        if (node.kind == 2 && node.bytes.size() >= 4096) {
            reader.checkpoint(); const auto count = (node.bytes.size() + 511) / 512;
            node.start = static_cast<std::uint32_t>(cursor); chain(cursor, count);
            std::copy(node.bytes.begin(), node.bytes.end(), output.begin() + static_cast<std::ptrdiff_t>((cursor + 1) * 512)); cursor += count;
        }
    }
    nodes[0].start = minis == 0 ? 0xfffffffeU : static_cast<std::uint32_t>(cursor);
    if (minis != 0) { chain(cursor, minis); std::copy(mini.begin(), mini.end(), output.begin() + static_cast<std::ptrdiff_t>((cursor + 1) * 512)); cursor += minis; }
    put(60, minifats == 0 ? 0xfffffffeU : cursor, 4); put(64, minifats, 4);
    if (minifats != 0) {
        chain(cursor, minifats);
        for (std::uint64_t i = 0; i < minifats * 128; ++i) { put((cursor + 1) * 512 + i * 4, i < mini_fat.size() ? mini_fat[static_cast<std::size_t>(i)] : 0xffffffffU, 4); }
        cursor += minifats;
    }
    for (std::size_t i = 0; i < nodes.size(); ++i) {
        const auto& node = nodes[i]; const auto at = 512 + i * 128;
        for (std::size_t c = 0; c < node.name.size(); ++c) { put(at + c * 2, static_cast<unsigned char>(node.name[c]), 2); }
        put(at + 64, (node.name.size() + 1) * 2, 2); put(at + 66, node.kind, 1); put(at + 67, node.color, 1);
        put(at + 68, node.left, 4); put(at + 72, node.right, 4); put(at + 76, node.child, 4); put(at + 116, node.start, 4);
        put(at + 120, i == 0 ? mini.size() : node.bytes.size(), 8);
    }
    for (std::uint64_t i = 0; i < fats; ++i) { fat[static_cast<std::size_t>(cursor + i)] = 0xfffffffdU; }
    for (std::size_t i = 0; i < fat.size(); ++i) { put((cursor + 1) * 512 + i * 4, fat[i], 4); }
    return output;
}
}
