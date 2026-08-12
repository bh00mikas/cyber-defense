def load_feed(filename):
    with open(filename, "r") as file:
        domains = {
            line.strip().lower()
            for line in file
            if line.strip()
        }

    return domains


def update_blacklist(feed_file, blacklist_file):
    feed_domains = load_feed(feed_file)

    try:
        with open(blacklist_file, "r") as file:
            existing_domains = {
                line.strip().lower()
                for line in file
                if line.strip()
            }
    except FileNotFoundError:
        existing_domains = set()

    all_domains = existing_domains | feed_domains

    with open(blacklist_file, "w") as file:
        for domain in sorted(all_domains):
            file.write(domain + "\n")

    print(f"Feed domains: {len(feed_domains)}")
    print(f"Existing domains: {len(existing_domains)}")
    print(f"Total blacklist domains: {len(all_domains)}")


if __name__ == "__main__":
    update_blacklist(
        "test_feed.txt",
        "blacklist.txt"
    )