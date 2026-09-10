import Levenshtein

def sub_idx(indexes, name, token='$'):
    for i in indexes:
        name = name[:i] + f'{token}' + name[i+1:]
    return name

def get_indexes(ops):
        return [idx[1] for idx in ops]


def inverse_preprocess(filenames):
    # find longest substring in file names
    most_ops = 0
    op_set = None
    f1 = filenames[0]
    for f2 in filenames[1:]:
        ops = Levenshtein.editops(f1, f2)
        
        for idx in get_indexes(ops):
             f1 = sub_idx([idx], f1, token='$')
            
    
        
    print(f1)



if __name__ == "__main__":
    import sys
    input_file = sys.argv[1]
    with open(input_file, 'r') as f:
        filenames = f.read().splitlines()

    filenames = [f.strip() for f in filenames]
    filenames = [f.strip('",') for f in filenames]
    
    inverse_preprocess(filenames)