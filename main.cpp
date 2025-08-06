#include <QApplication>
#include <QMainWindow>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QComboBox>
#include <QPushButton>
#include <QTextEdit>
#include <QLabel>
#include <QFileDialog>
#include <QMessageBox>
#include <QString>
#include <string>
#include <vector>
#include <algorithm>
#include <fstream>

// Abstract Cipher base class
class Cipher {
public:
    virtual std::string encrypt(const std::string& text, const std::string& key) = 0;
    virtual std::string decrypt(const std::string& text, const std::string& key) = 0;
    virtual bool isValidKey(const std::string& key) = 0;
    virtual ~Cipher() {}
};

// Caesar Cipher
class CaesarCipher : public Cipher {
public:
    std::string encrypt(const std::string& text, const std::string& key) override {
        int shift = std::stoi(key);
        std::string result = text;
        for (char& c : result) {
            if (std::isalpha(c)) {
                char base = std::isupper(c) ? 'A' : 'a';
                c = static_cast<char>(base + (c - base + shift) % 26);
            }
        }
        return result;
    }

    std::string decrypt(const std::string& text, const std::string& key) override {
        int shift = std::stoi(key);
        return encrypt(text, std::to_string(-shift));
    }

    bool isValidKey(const std::string& key) override {
        try {
            int shift = std::stoi(key);
            return shift >= 0 && shift <= 25;
        } catch (...) {
            return false;
        }
    }
};

// Atbash Cipher
class AtbashCipher : public Cipher {
public:
    std::string encrypt(const std::string& text, const std::string& /*key*/) override {
        std::string result = text;
        for (char& c : result) {
            if (std::isalpha(c)) {
                char base = std::isupper(c) ? 'A' : 'a';
                c = static_cast<char>(base + ('Z' - (std::isupper(c) ? c : c - 32)));
            }
        }
        return result;
    }

    std::string decrypt(const std::string& text, const std::string& key) override {
        return encrypt(text, key);
    }

    bool isValidKey(const std::string& key) override {
        return key.empty();
    }
};

// Vigenère Cipher
class VigenereCipher : public Cipher {
public:
    std::string encrypt(const std::string& text, const std::string& key) override {
        std::string result = text;
        std::string cleanKey = key;
        for (char& c : cleanKey) c = std::toupper(c);
        size_t keyIndex = 0;
        for (size_t i = 0; i < text.length(); ++i) {
            if (std::isalpha(text[i])) {
                char base = std::isupper(text[i]) ? 'A' : 'a';
                int shift = cleanKey[keyIndex % cleanKey.length()] - 'A';
                result[i] = static_cast<char>(base + (text[i] - base + shift) % 26);
                keyIndex++;
            }
        }
        return result;
    }

    std::string decrypt(const std::string& text, const std::string& key) override {
        std::string result = text;
        std::string cleanKey = key;
        for (char& c : cleanKey) c = std::toupper(c);
        size_t keyIndex = 0;
        for (size_t i = 0; i < text.length(); ++i) {
            if (std::isalpha(text[i])) {
                char base = std::isupper(text[i]) ? 'A' : 'a';
                int shift = cleanKey[keyIndex % cleanKey.length()] - 'A';
                result[i] = static_cast<char>(base + (text[i] - base - shift + 26) % 26);
                keyIndex++;
            }
        }
        return result;
    }

    bool isValidKey(const std::string& key) override {
        return !key.empty() && std::all_of(key.begin(), key.end(),
                                           [](char c) { return std::isalpha(c); });
    }
};

// Simple Substitution Cipher
class SimpleSubstitutionCipher : public Cipher {
private:
    std::string substitutionMap;
public:
    std::string encrypt(const std::string& text, const std::string& key) override {
        substitutionMap = key;
        std::string result = text;
        for (char& c : result) {
            if (std::isalpha(c)) {
                char base = std::isupper(c) ? 'A' : 'a';
                int index = c - base;
                c = std::isupper(c) ? std::toupper(substitutionMap[index]) :
                        substitutionMap[index];
            }
        }
        return result;
    }

    std::string decrypt(const std::string& text, const std::string& key) override {
        substitutionMap = key;
        std::string reverseMap(26, ' ');
        for (size_t i = 0; i < 26; ++i) {
            reverseMap[substitutionMap[i] - 'a'] = static_cast<char>('a' + i);
        }
        std::string result = text;
        for (char& c : result) {
            if (std::isalpha(c)) {
                char base = std::isupper(c) ? 'A' : 'a';
                int index = c - base;
                c = std::isupper(c) ? std::toupper(reverseMap[index]) :
                        reverseMap[index];
            }
        }
        return result;
    }

    bool isValidKey(const std::string& key) override {
        if (key.length() != 26) return false;
        std::vector<bool> used(26, false);
        for (char c : key) {
            if (!std::islower(c) || used[c - 'a']) return false;
            used[c - 'a'] = true;
        }
        return true;
    }
};

// Columnar Transposition Cipher
class ColumnarTranspositionCipher : public Cipher {
public:
    std::string encrypt(const std::string& text, const std::string& key) override {
        size_t cols = key.length();
        size_t rows = (text.length() + cols - 1) / cols;
        std::vector<std::vector<char>> grid(rows, std::vector<char>(cols, ' '));

        // Fill grid
        size_t k = 0;
        for (size_t i = 0; i < rows && k < text.length(); ++i) {
            for (size_t j = 0; j < cols && k < text.length(); ++j) {
                grid[i][j] = text[k++];
            }
        }

        // Get column order
        std::vector<std::pair<char, size_t>> keyOrder;
        for (size_t i = 0; i < key.length(); ++i) {
            keyOrder.emplace_back(key[i], i);
        }
        std::sort(keyOrder.begin(), keyOrder.end());

        // Read columns in order
        std::string result;
        for (const auto& pair : keyOrder) {
            size_t col = pair.second;
            for (size_t i = 0; i < rows; ++i) {
                if (grid[i][col] != ' ') result += grid[i][col];
            }
        }
        return result;
    }

    std::string decrypt(const std::string& text, const std::string& key) override {
        size_t cols = key.length();
        size_t rows = (text.length() + cols - 1) / cols;
        std::vector<std::vector<char>> grid(rows, std::vector<char>(cols, ' '));

        // Get column order
        std::vector<std::pair<char, size_t>> keyOrder;
        for (size_t i = 0; i < key.length(); ++i) {
            keyOrder.emplace_back(key[i], i);
        }
        std::sort(keyOrder.begin(), keyOrder.end());

        // Fill grid by columns
        size_t k = 0;
        for (const auto& pair : keyOrder) {
            size_t col = pair.second;
            for (size_t i = 0; i < rows && k < text.length(); ++i) {
                grid[i][col] = text[k++];
            }
        }

        // Read grid row by row
        std::string result;
        for (size_t i = 0; i < rows; ++i) {
            for (size_t j = 0; j < cols; ++j) {
                if (grid[i][j] != ' ') result += grid[i][j];
            }
        }
        return result;
    }

    bool isValidKey(const std::string& key) override {
        return !key.empty() && std::all_of(key.begin(), key.end(),
                                           [](char c) { return std::isalpha(c); });
    }
};

// XOR Cipher
class XORCipher : public Cipher {
public:
    std::string encrypt(const std::string& text, const std::string& key) override {
        std::string result = text;
        char keyChar = key[0];
        for (char& c : result) {
            c = c ^ keyChar;
        }
        return result;
    }

    std::string decrypt(const std::string& text, const std::string& key) override {
        return encrypt(text, key); // XOR is its own inverse
    }

    bool isValidKey(const std::string& key) override {
        return key.length() == 1;
    }
};

// Bonus: ROT13 Cipher
class ROT13Cipher : public Cipher {
public:
    std::string encrypt(const std::string& text, const std::string& /*key*/) override {
        std::string result = text;
        for (char& c : result) {
            if (std::isalpha(c)) {
                char base = std::isupper(c) ? 'A' : 'a';
                c = static_cast<char>(base + (c - base + 13) % 26);
            }
        }
        return result;
    }

    std::string decrypt(const std::string& text, const std::string& key) override {
        return encrypt(text, key);
    }

    bool isValidKey(const std::string& key) override {
        return key.empty();
    }
};

// Main GUI Window
class CipherWindow : public QMainWindow {
    Q_OBJECT
private:
    std::vector<Cipher*> ciphers;
    QComboBox* cipherCombo;
    QLineEdit* inputText;
    QLineEdit* keyInput;
    QTextEdit* outputText;
    QPushButton* encryptButton;
    QPushButton* decryptButton;
    QPushButton* saveButton;
    QPushButton* loadButton;

public:
    CipherWindow(QWidget* parent = nullptr) : QMainWindow(parent) {
        // Initialize ciphers
        ciphers.push_back(new CaesarCipher());
        ciphers.push_back(new AtbashCipher());
        ciphers.push_back(new VigenereCipher());
        ciphers.push_back(new SimpleSubstitutionCipher());
        ciphers.push_back(new ColumnarTranspositionCipher());
        ciphers.push_back(new XORCipher());
        ciphers.push_back(new ROT13Cipher());

        // Setup GUI
        QWidget* centralWidget = new QWidget(this);
        setCentralWidget(centralWidget);
        QVBoxLayout* mainLayout = new QVBoxLayout(centralWidget);

        // Cipher selection
        cipherCombo = new QComboBox();
        cipherCombo->addItems({"Caesar", "Atbash", "Vigenère", "Simple Substitution",
                               "Columnar Transposition", "XOR", "ROT13"});
        mainLayout->addWidget(new QLabel("Select Cipher:"));
        mainLayout->addWidget(cipherCombo);

        // Input text
        mainLayout->addWidget(new QLabel("Input Text:"));
        inputText = new QLineEdit();
        mainLayout->addWidget(inputText);

        // Key input
        mainLayout->addWidget(new QLabel("Key:"));
        keyInput = new QLineEdit();
        mainLayout->addWidget(keyInput);

        // Output text
        mainLayout->addWidget(new QLabel("Output:"));
        outputText = new QTextEdit();
        outputText->setReadOnly(true);
        mainLayout->addWidget(outputText);

        // Buttons
        QHBoxLayout* buttonLayout = new QHBoxLayout();
        encryptButton = new QPushButton("Encrypt");
        decryptButton = new QPushButton("Decrypt");
        saveButton = new QPushButton("Save");
        loadButton = new QPushButton("Load");
        buttonLayout->addWidget(encryptButton);
        buttonLayout->addWidget(decryptButton);
        buttonLayout->addWidget(saveButton);
        buttonLayout->addWidget(loadButton);
        mainLayout->addLayout(buttonLayout);

        // Connect signals
        connect(encryptButton, &QPushButton::clicked, this, &CipherWindow::encrypt);
        connect(decryptButton, &QPushButton::clicked, this, &CipherWindow::decrypt);
        connect(saveButton, &QPushButton::clicked, this, &CipherWindow::save);
        connect(loadButton, &QPushButton::clicked, this, &CipherWindow::load);

        setWindowTitle("Cipher Suite");
        resize(600, 400);
    }

    ~CipherWindow() {
        for (Cipher* cipher : ciphers) {
            delete cipher;
        }
    }

private slots:
    void encrypt() {
        int index = cipherCombo->currentIndex();
        std::string text = inputText->text().toStdString();
        std::string key = keyInput->text().toStdString();

        if (!ciphers[index]->isValidKey(key)) {
            QMessageBox::warning(this, "Error", "Invalid key for selected cipher!");
            return;
        }

        std::string result = ciphers[index]->encrypt(text, key);
        outputText->setText(QString::fromStdString(result));
    }

    void decrypt() {
        int index = cipherCombo->currentIndex();
        std::string text = inputText->text().toStdString();
        std::string key = keyInput->text().toStdString();

        if (!ciphers[index]->isValidKey(key)) {
            QMessageBox::warning(this, "Error", "Invalid key for selected cipher!");
            return;
        }

        std::string result = ciphers[index]->decrypt(text, key);
        outputText->setText(QString::fromStdString(result));
    }

    void save() {
        QString fileName = QFileDialog::getSaveFileName(this, "Save File");
        if (!fileName.isEmpty()) {
            std::ofstream file(fileName.toStdString());
            if (file.is_open()) {
                file << outputText->toPlainText().toStdString();
                file.close();
            } else {
                QMessageBox::warning(this, "Error", "Unable to save file!");
            }
        }
    }

    void load() {
        QString fileName = QFileDialog::getOpenFileName(this, "Load File");
        if (!fileName.isEmpty()) {
            std::ifstream file(fileName.toStdString());
            if (file.is_open()) {
                std::string content((std::istreambuf_iterator<char>(file)),
                                    std::istreambuf_iterator<char>());
                inputText->setText(QString::fromStdString(content));
                file.close();
            } else {
                QMessageBox::warning(this, "Error", "Unable to load file!");
            }
        }
    }
};

#include "main.moc" // Include the moc-generated file

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    CipherWindow window;
    window.show();
    return app.exec();
}
