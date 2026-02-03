import sys


class TextLoader:
    def __init__(self, filename):
        self.filename = filename

    def load_text(self):
        try:
            with open(self.filename, 'r', encoding='utf-8') as file:
                return file.read()
        except FileNotFoundError:
            print(f"Erro: O arquivo '{self.filename}' especificado não foi encontrado.")
            sys.exit(1)
        except Exception as e:
            print(f"Ocorreu o seguinte erro ao ler o arquivo: {e}")
            print("O programa agora sairá...")
            sys.exit(1)


class WordlistGenerator:
    def __init__(self, text):
        self.text = text
        self.wordlist = []

    def generate(self):
        text_lower = self.text.lower()

        # Filtros
        # Optei por remover parẽnteses porque dependendo do texto, fica feio com a pontuação não fechada
        # tipo "(adicionando", "adicionando)", etc
        pontuacao = '.,;!?()'
        for char in pontuacao:
            text_lower = text_lower.replace(char, '')

        words = text_lower.split()

        # Agora falta processar cada palavra pra pegar só as que não estiverem repetidas
        unique_words = []
        for word in words:
            if len(word) >= 3:
                # pra entrar aqui tem que ter pelo menos 3 caracteres e não pode já estar presente na lista de words temporária
                if word not in unique_words:
                    unique_words.append(word)

        self.wordlist = unique_words
        return self.wordlist

    def save(self, filename):
        try:
            with open(filename, 'w', encoding='utf-8') as file:
                for word in self.wordlist:
                    file.write(word + '\n')
            print("Sucesso!")
            print(f"Wordlist salva em: {filename}")
            print(f"Total de palavras extraídas: {len(self.wordlist)}")
        except Exception as e:
            print(f"Houv eo seguinte erro ao salvar o arquivo: {e}")
            sys.exit(1)


def main():
    # O programa só vai aceitar 3 argumentos, contando com sys.argv[0] - nome do arquivo
    if len(sys.argv) != 3:
        print("Formad de uso: python3 wordlist_generator.py <arquivo_entrada> <arquivo_saida>")
        print("Exemplo: python3 wordlist_generator.py input.txt wordlist.txt")
        sys.exit(1)

    input_file = sys.argv[1]
    output_file = sys.argv[2]

    print(f"Carregando arquivo: {input_file}...")
    loader = TextLoader(input_file)
    text = loader.load_text()

    print("Processando texto...")
    generator = WordlistGenerator(text)
    generator.generate()

    generator.save(output_file)

if __name__ == "__main__":
    main()
